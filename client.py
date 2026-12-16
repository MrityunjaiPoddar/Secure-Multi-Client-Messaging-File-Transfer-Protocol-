import json
import socket
import threading
import queue
import time
import msvcrt
from pathlib import Path

import ssl
import hashlib
from getpass import getpass
import base64

from e2e_crypto import (
    get_user_directories,
    initialize_user_storage,
    load_private_key,
    load_public_key,
    encrypt_message,
    decrypt_message,
    encrypt_file_bytes,
    decrypt_file_bytes,
)

def get_active_storage():
    """Return the storage directories for the logged-in user."""

    if logged_in_username is None:
        raise RuntimeError("Please log in first.")

    return get_user_directories(logged_in_username)

HOST = "127.0.0.1"
PORT = 5000

BASE_DIR = Path(__file__).resolve().parent
CLIENT_STORAGE = BASE_DIR / "client_storage"

CERT_FILE = BASE_DIR / "server.crt"
# CERT_FILE = BASE_DIR / "invalid.crt"


def register_public_key():
    """Publish the logged-in user's public key to the server."""

    if logged_in_username is None:
        print("Please log in first.")
        return

    directories = get_user_directories(logged_in_username)
    public_key_path = directories["keys"] / "public.pem"

    if not public_key_path.exists():
        print("Public key not found. Initialize E2E keys first.")
        return

    public_key_data = public_key_path.read_bytes()

    encoded_key = base64.b64encode(
        public_key_data
    ).decode("ascii")

    if not send_command(f"REGISTER_KEY {encoded_key}"):
        return

    response = wait_for_response()
    display_response(response)

def get_remote_public_key(username):
    """Retrieve another user's public key from the server."""

    if logged_in_username is None:
        print("Please log in first.")
        return None

    if not send_command(f"GET_PUBLIC_KEY {username}"):
        return None

    response = wait_for_response()
    parts = response.split(maxsplit=3)

    if len(parts) < 4 or parts[2] != "PUBLIC_KEY_FOUND":
        display_response(response)
        return None

    returned_username = parts[3].split(maxsplit=1)[0]

    if returned_username != username:
        print("The server returned a key for the wrong user.")
        return None

    try:
        encoded_key = parts[3].split(maxsplit=1)[1]

        key_bytes = base64.b64decode(
            encoded_key,
            validate=True,
        )

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        public_key = serialization.load_pem_public_key(key_bytes)

        if not isinstance(public_key, rsa.RSAPublicKey):
            print("Invalid public-key type.")
            return None

        if public_key.key_size < 3072:
            print("Public key is too small.")
            return None

        return public_key

    except (ValueError, TypeError, IndexError):
        print("Could not decode or validate the public key.")
        return None

def calculate_sha256(file_path):
    """Calculate the SHA-256 digest of a file."""

    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(64 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()

class ClientConnection:
    def __init__(self, sock):
        self.socket = sock
        self.buffer = bytearray()
        self.send_lock = threading.Lock()

    def read_line(self):
        while True:
            index = self.buffer.find(b"\n")
            if index != -1:
                line = self.buffer[:index]
                del self.buffer[:index + 1]
                return line.decode("utf-8")

            data = self.socket.recv(4096)
            if not data:
                raise ConnectionError(
                    "Server closed the connection."
                )
            self.buffer.extend(data)

    def read_exactly(self, size):
        while len(self.buffer) < size:
            data = self.socket.recv(4096)
            if not data:
                raise ConnectionError(
                    "Connection closed during file transfer."
                )
            self.buffer.extend(data)

        data = bytes(
            self.buffer[:size]
        )
        del self.buffer[:size]

        return data

    def send_line(self, message):

        data = (
            message + "\n"
        ).encode("utf-8")

        with self.send_lock:

            self.socket.sendall(data)

connection = None
running = True
logged_in_username = None
login_attempt_username = None
logged_in_private_key = None

download_success = False

response_queue = queue.Queue()
file_request_queue = queue.Queue()

def send_command(message):
    try:
        connection.send_line(message)
        return True
    except (
        OSError,
        ConnectionError
    ):
        print("\nConnection to server lost.")
        return False

def display_response(message):
    parts = message.split()
    if len(parts) < 3:
        print(
            f"\nServer: {message}"
        )

        return
    code = parts[0]
    status = parts[1]
    response_name = parts[2]

    if status.startswith("Status."):

        status = status.split(
            ".",
            1
        )[1]

    extra = ""

    if len(parts) > 3:

        extra = " ".join(parts[3:])

    if extra:

        print(
            f"\n[{code} {status}] "
            f"{response_name} {extra}"
        )

    else:

        print(
            f"\n[{code} {status}] "
            f"{response_name}"
        )

def unique_file_path(directory, filename):
    """
    Return a non-existing path.
    If filename already exists:
        file.txt -> file_1.txt -> file_2.txt -> ...
    """
    path = directory / filename
    if not path.exists():
        return path
    
    stem = path.stem
    suffix = path.suffix
    counter = 1

    while True:
        candidate = directory / f"{stem}_{counter}{suffix}"

        if not candidate.exists():
            return candidate

        counter += 1


def receive_file(sender, filename, filesize, expected_digest):
    """Receive a file, verify its integrity, decrypt it, and save it."""
    global download_success
    if logged_in_username is None:
        print("Cannot receive a file: no user is logged in.")
        return False

    directories = get_active_storage()

    # Select the destination directory.
    if sender == "server":
        download_success = False
        directory = directories["downloaded"]
    else:
        directory = directories["received"] / sender

    directory.mkdir(parents=True, exist_ok=True)

    file_path = unique_file_path(directory, filename)

    temporary_path = file_path.with_name(
        file_path.name + ".part"
    )

    digest = hashlib.sha256()

    try:
        # Step 1: Receive the exact number of encrypted bytes.
        remaining = filesize

        with temporary_path.open("wb") as file:
            while remaining > 0:
                chunk_size = min(64 * 1024, remaining)

                data = connection.read_exactly(chunk_size)

                if not data or len(data) != chunk_size:
                    raise ConnectionError(
                        "Incomplete file received."
                    )

                file.write(data)
                digest.update(data)

                remaining -= len(data)

        # Step 2: Verify the encrypted file's SHA-256 digest.
        actual_digest = digest.hexdigest()

        if actual_digest.lower() != expected_digest.lower():
            temporary_path.unlink(missing_ok=True)

            print()
            print(f"FILE_INTEGRITY_FAILED {filename}")
            print(
                "The received file did not match its expected "
                "SHA-256 digest."
            )

            return False

        print()
        print("Encrypted file integrity verification: PASS")

        # Step 3: Ensure the recipient's private key is available.
        if logged_in_private_key is None:
            raise ValueError(
                "Your private key is unavailable. "
                "Please log in again."
            )

        # Step 4: Read and decrypt the encrypted container.
        encrypted_data = temporary_path.read_bytes()

        plaintext = decrypt_file_bytes(
            encrypted_data,
            logged_in_private_key,
        )

        # decrypt_file_bytes() also verifies the original file's
        # size and SHA-256 digest.

        print("Decryption successful.")
        print("Original file SHA-256 verification: PASS")

        # Step 5: Replace the encrypted temporary file with plaintext.
        with temporary_path.open("wb") as file:
            file.write(plaintext)

        # Step 6: Save the decrypted file.
        temporary_path.replace(file_path)

        if sender == "server":
            download_success = True

        print()
        print(f"FILE_RECEIVED {filename}")
        print("Integrity verification: PASS")
        print(f"Saved to: {file_path}")

        return True

    except Exception as error:
        if sender == "server":
            download_success = False

        temporary_path.unlink(missing_ok=True)

        print()
        print(f"FILE_RECEIVE_FAILED {filename}: {error}")

        return False

    
def receive_from_server():
    global running
    while running:
        try:
            message = connection.read_line()

            if not message:

                continue

            parts = message.split()

            if not parts:

                continue

            if parts[0] == "MESSAGE":

                if len(parts) >= 3:

                    sender = parts[1]

                    encrypted_envelope = message.split(
                        " ",
                        2
                    )[2]

                    if logged_in_private_key is None:
                        print(
                            f"\n[MSG from {sender}] "
                            "Cannot decrypt: private key is unavailable."
                        )
                        continue

                    try:
                        plaintext = decrypt_message(
                            encrypted_envelope,
                            logged_in_private_key,
                        )

                        print(
                            f"\n[MSG from {sender}] "
                            f"{plaintext}"
                        )

                    except Exception:
                        print(
                            f"\n[MSG from {sender}] "
                            "Decryption failed. The message may be "
                            "corrupted or encrypted for another recipient."
                        )

                continue

            if parts[0] == "BROADCAST_MESSAGE":
                if len(parts) >= 3:
                    sender = parts[1]

                    envelope = message.split(" ", 2)[2]

                    try:
                        if logged_in_private_key is None:
                            print(
                                "\nCannot decrypt broadcast: "
                                "your private key is not loaded."
                            )
                            continue

                        plaintext = decrypt_message(
                            envelope,
                            logged_in_private_key,
                        )

                        print(
                            f"\n[BROADCAST from {sender}] {plaintext}"
                        )

                    except Exception as error:
                        print(
                            f"\nCould not decrypt broadcast from "
                            f"{sender}: {error}"
                        )

                continue

            if parts[0] == "FILE_REQUEST":

                if len(parts) == 3:

                    requester = parts[1]

                    filename = parts[2]

                    file_request_queue.put(
                        (
                            requester,
                            filename
                        )
                    )

                continue

            if parts[0] == "FILE":

                if len(parts) == 5:

                    sender = parts[1]

                    filename = parts[2]

                    try:
                        filesize = int(parts[3])
                    except ValueError:
                        print("\nInvalid file size received.")
                        continue

                    expected_digest = parts[4]
                    if (
                        filesize < 0
                        or len(expected_digest) != 64
                        or any(
                            c not in "0123456789abcdef"
                            for c in expected_digest.lower()
                        )
                    ):
                        print("\nInvalid file metadata received.")
                        continue

                    receive_file(
                        sender,
                        filename,
                        filesize,
                        expected_digest
                    )

                continue

            if len(parts) >= 3 and parts[2] in (
                "REQUEST_SENT",
                "REQUEST_DECLINED",
                "FILE_NOT_FOUND_ON_SERVER"
            ):

                display_response(message)

                continue

            response_queue.put(message)

        except (
            ConnectionError,
            OSError
        ):

            if running:

                print(
                    "\nConnection to server lost."
                )

            break

def wait_for_response():
    return response_queue.get()

def handle_file_request(
    requester,
    filename
):

    print()
    print("=" * 50)
    print("FILE REQUEST")
    print("=" * 50)

    print(
        f"{requester} is requesting: "
        f"{filename}"
    )

    print(
        "Approve? (Y/N): ",
        end="",
        flush=True
    )

    while True:
        key = msvcrt.getwch().upper()
        if key == "Y":
            print("Y")
            send_command(
                f"APPROVE "
                f"{requester} "
                f"{filename}"
            )
            break
        elif key == "N":
            print("N")
            send_command(
                f"DECLINE "
                f"{requester} "
                f"{filename}"
            )
            break
    print("=" * 50)

def process_file_requests():
    while True:
        try:

            requester, filename = (
                file_request_queue.get_nowait()
            )

        except queue.Empty:

            break

        handle_file_request(
            requester,
            filename
        )

def register(command):
    """Register a user, initialize local storage, and publish the public key."""

    global logged_in_username

    parts = command.split(maxsplit=2)

    if len(parts) != 3:
        print("Usage: REGISTER <username> <password>")
        return

    username = parts[1]
    private_key_password = parts[2]

    if not send_command(command):
        return

    response = wait_for_response()
    display_response(response)

    response_parts = response.split()

    if (
        len(response_parts) >= 3
        and response_parts[2] == "USER_REGISTERED"
    ):
        try:
            print("\nRegistration successful.")
            print("Setting up local storage and encryption keys.")

            directories = initialize_user_storage(
                username,
                private_key_password,
            )

            print("Local storage initialized successfully.")
            print(f"User directory: {directories['user_dir']}")
            print("RSA encryption key pair generated successfully.")

            # Authenticate before uploading the public key.
            print("\nLogging in to register the public key...")
            login(f"LOGIN {username} {private_key_password}")

            # Only publish the key if login succeeded.
            if logged_in_username == username:
                print("Registering public key with server...")
                register_public_key()
            else:
                print(
                    "Automatic login failed. "
                    "Log in manually and register the public key afterward."
                )

        except Exception as error:
            print(f"E2E initialization failed: {error}")
            print(
                "Your account may already be registered. "
                "Do not register it again just to generate keys."
            )


def login(command):
    global login_attempt_username
    global logged_in_username
    global logged_in_private_key

    # Reset local session state before attempting login.
    logged_in_private_key = None
    logged_in_username = None

    parts = command.split(maxsplit=2)

    if len(parts) != 3:
        print("Usage: LOGIN <username> <password>")
        return

    login_attempt_username = parts[1]
    account_password = parts[2]

    if not send_command(command):
        return

    response = wait_for_response()
    display_response(response)

    response_parts = response.split()

    if (
        len(response_parts) < 3
        or response_parts[2] != "LOGIN_SUCCESSFUL"
    ):
        return

    username = login_attempt_username
    private_key_password = account_password

    try:
        directories = get_user_directories(username)

        private_key_path = directories["keys"] / "private.pem"
        public_key_path = directories["keys"] / "public.pem"

        # Initialize keys for users who do not have either key file.
        if (
            not private_key_path.exists()
            and not public_key_path.exists()
        ):
            print("\nEncryption keys are not initialized.")

            initialize_user_storage(
                username,
                private_key_password,
            )

        elif (
            not private_key_path.exists()
            or not public_key_path.exists()
        ):
            raise RuntimeError(
                "Incomplete key pair found. "
                "Restore the missing key file instead of "
                "generating a replacement automatically."
            )

        # Unlock and retain the private key for incoming messages.
        private_key = load_private_key(
            username,
            private_key_password,
        )

        # Set session state only after local key setup succeeds.
        logged_in_private_key = private_key
        logged_in_username = username

        print(f"Logged in as {logged_in_username}")
        print(f"User storage: {directories['user_dir']}")

    except Exception as error:
        logged_in_private_key = None
        logged_in_username = None

        print(f"Local encryption setup failed: {error}")
        print(
            "Server authentication succeeded, but local E2EE "
            "initialization failed. Log in again after resolving "
            "the key issue."
        )


def list_users(command):

    send_command(command)

    response = wait_for_response()

    display_response(response)
def send_message(command):
    """Encrypt and send a private message using E2EE."""

    if logged_in_username is None:
        print("Please log in first.")
        return

    parts = command.split(maxsplit=2)

    if len(parts) != 3:
        print("Usage: MSG <username> <message>")
        return

    recipient = parts[1]
    plaintext = parts[2]

    if not plaintext.strip():
        print("Message cannot be empty.")
        return

    # Retrieve the recipient's public key from the server.
    recipient_public_key = get_remote_public_key(recipient)

    if recipient_public_key is None:
        print("Message not sent: recipient's public key unavailable.")
        return

    try:
        # Encrypt the message locally before sending it.
        encrypted_envelope = encrypt_message(
            plaintext,
            recipient_public_key,
        )

        # The JSON envelope contains no spaces because the encryption
        # function serializes it using compact JSON separators.
        outgoing_command = (
            f"MSG {recipient} {encrypted_envelope}"
        )

    except Exception as error:
        print(f"Message encryption failed: {error}")
        return

    if not send_command(outgoing_command):
        return

    response = wait_for_response()
    display_response(response)

def broadcast(command):
    if logged_in_username is None:
        print("Please log in first.")
        return

    parts = command.split(maxsplit=1)

    if len(parts) != 2 or not parts[1].strip():
        print("Usage: BROADCAST <message>")
        return

    plaintext = parts[1]

    # Retrieve the currently active users.
    if not send_command("LIST"):
        return

    response = wait_for_response()
    response_parts = response.split()

    if (
        len(response_parts) < 4
        or response_parts[2] != "ACTIVE_USERS"
    ):
        display_response(response)
        return

    try:
        user_count = int(response_parts[3])
        active_usernames = response_parts[4:4 + user_count]
    except (ValueError, IndexError):
        print("Could not parse the active-user list.")
        return

    encrypted_messages = {}

    for username in active_usernames:
        try:
            if username == logged_in_username:
                # Use the sender's own local public key.
                public_key = load_public_key(logged_in_username)
            else:
                # Obtain the recipient's public key from the server.
                public_key = get_remote_public_key(username)

            if public_key is None:
                print(
                    f"Broadcast cancelled: could not obtain "
                    f"the public key for {username}."
                )
                return

            encrypted_messages[username] = encrypt_message(
                plaintext,
                public_key,
            )

        except Exception as error:
            print(
                f"Could not encrypt the broadcast for "
                f"{username}: {error}"
            )
            return

    # The compact JSON prevents spaces inside the payload.
    payload = json.dumps(
        encrypted_messages,
        separators=(",", ":"),
    )

    if not send_command(f"BROADCAST {payload}"):
        return

    response = wait_for_response()
    display_response(response)

def upload(command):
    """Encrypt a local file and upload it to the server."""

    if logged_in_username is None:
        print("Please log in first.")
        return

    local_path = command[len("UPLOAD"):].strip()

    if not local_path:
        print("Usage: UPLOAD <local_file_path>")
        return

    path = Path(local_path)

    if not path.is_file():
        print("Local file does not exist.")
        return

    try:
        # Read the original file.
        file_data = path.read_bytes()

        # Load the uploader's public key.
        public_key = load_public_key(logged_in_username)

        # Encrypt the file locally.
        encrypted_data = encrypt_file_bytes(
            file_data,
            public_key,
        )

        # Calculate metadata for the encrypted container.
        filename = path.name
        filesize = len(encrypted_data)

        digest = hashlib.sha256(
            encrypted_data
        ).hexdigest()

        # Request permission to upload the encrypted file.
        command_message = (
            f"UPLOAD {filename} {filesize} {digest}"
        )

        if not send_command(command_message):
            return

        response = wait_for_response()
        display_response(response)

        if "READY_TO_RECEIVE" not in response:
            return

        # Send the encrypted file bytes.
        with connection.send_lock:
            connection.socket.sendall(encrypted_data)

        # Receive the server's final response.
        response = wait_for_response()
        display_response(response)

    except Exception as error:
        print(f"Upload failed: {error}")

def download(command):
    """Request a file download and wait for completion."""
    global download_success

    if logged_in_username is None:
        print("Please log in first.")
        return

    filename = command[len("DOWNLOAD"):].strip()

    if not filename:
        print("Usage: DOWNLOAD <filename>")
        return

    download_success = False
    # Send the download request.
    if not send_command(f"DOWNLOAD {filename}"):
        return

    # The server responds with FILE_FOUND or an error.
    response = wait_for_response()
    display_response(response)

    if "FILE_FOUND" not in response:
        print("Download could not be started.")
        return

    # receive_from_server() handles the FILE metadata event
    # and calls receive_file(), which receives and decrypts
    # the file bytes.
    #
    # Wait for the server's final response after the file
    # has been received and processed.
    response = wait_for_response()
    display_response(response)

    if "DOWNLOAD_COMPLETE" in response and download_success:
        print("Download completed successfully.")
    else:
        print("Download did not complete successfully.")

def send_file(command):
    """Encrypt a local file for the recipient and send it through the server."""

    if logged_in_username is None:
        print("Please log in first.")
        return

    # Expected command: SEND <username> <filename>
    parts = command.split(maxsplit=2)

    if len(parts) != 3:
        print("Usage: SEND <username> <filename>")
        return

    receiver_username = parts[1]
    filename = parts[2]

    # Validate the filename locally.
    if (
        not filename
        or filename in (".", "..")
        or "/" in filename
        or "\\" in filename
    ):
        print("Invalid filename.")
        return

    # Ask for the local file before initiating the server transfer.
    local_path = input(
        "Local path of file to send: "
    ).strip().strip('"')

    if not local_path:
        print("No file selected.")
        return

    path = Path(local_path)

    if not path.is_file():
        print("Local file does not exist.")
        return

    try:
        # Step 1: Retrieve the recipient's public key.
        recipient_public_key = get_remote_public_key(
            receiver_username
        )

        if recipient_public_key is None:
            print(
                "Could not obtain the recipient's public key. "
                "File transfer cancelled."
            )
            return

        # Step 2: Read and encrypt the file locally.
        original_data = path.read_bytes()

        encrypted_data = encrypt_file_bytes(
            original_data,
            recipient_public_key,
        )

        # Step 3: Calculate the digest of the encrypted container.
        encrypted_digest = hashlib.sha256(
            encrypted_data
        ).hexdigest()

        encrypted_size = len(encrypted_data)

        print(f"Original file size: {len(original_data)} bytes")
        print(f"Encrypted file size: {encrypted_size} bytes")

        # Step 4: Initiate the transfer.
        # The server will verify that the recipient is online.
        if not send_command(
            f"SEND {receiver_username} {filename}"
        ):
            return

        response = wait_for_response()
        display_response(response)

        if "READY_TO_RECEIVE" not in response:
            print("The server did not accept the file transfer.")
            return

        # Step 5: Send metadata for the encrypted file.
        # Protocol: FILE <filesize> <sha256>
        if not send_command(
            f"FILE {encrypted_size} {encrypted_digest}"
        ):
            return

        # Step 6: Send the encrypted bytes.
        with connection.send_lock:
            connection.socket.sendall(encrypted_data)

        # Step 7: Wait for the server's transfer result.
        response = wait_for_response()
        display_response(response)

        if "FILE_SENT" in response:
            print(
                f"Encrypted file {filename} sent to "
                f"{receiver_username}."
            )
        else:
            print("The server could not complete the file transfer.")

    except Exception as error:
        print(f"File transfer failed: {error}")

def request_file(command):
    send_command(command)

def logout(command):
    global logged_in_username
    global logged_in_private_key

    send_command(command)

    response = wait_for_response()
    display_response(response)

    if "LOGOUT_SUCCESSFUL" in response:
        logged_in_username = None
        logged_in_private_key = None

def print_help():

    print()
    print("=" * 50)
    print("COMMANDS")
    print("=" * 50)

    print("REGISTER <username> <password>")
    print("LOGIN <username> <password>")
    print("LIST")
    print("MSG <username> <message>")
    print("BROADCAST <message>")
    print("UPLOAD <local_file_path>")
    print("DOWNLOAD <filename>")
    print("SEND <username> <filename>")
    print("REQUEST <username> <filename>")
    print("LOGOUT")
    print("HELP")
    print("EXIT")

    print("=" * 50)

def command_loop():

    global running

    print_help()

    current_input = ""

    print(
        "\nclient> ",
        end="",
        flush=True
    )

    while running:
        if not file_request_queue.empty():
            print(
                "\r" + " " * (
                    len(current_input) + 20
                ) + "\r",
                end="",
                flush=True
            )

            current_input = ""

            process_file_requests()

            if running:

                print(
                    "\nclient> ",
                    end="",
                    flush=True
                )

            continue

        if msvcrt.kbhit():

            key = msvcrt.getwch()
            if key in (
                "\r",
                "\n"
            ):

                command = current_input.strip()

                print()

                current_input = ""

                if not command:

                    print(
                        "client> ",
                        end="",
                        flush=True
                    )

                    continue

                command_name = command.split(
                    maxsplit=1
                )[0].upper()

                if command_name == "EXIT":

                    running = False

                    break

                elif command_name == "HELP":

                    print_help()

                elif command_name == "REGISTER":

                    register(command)

                elif command_name == "LOGIN":

                    login(command)

                elif command_name == "LIST":

                    list_users(command)

                elif command_name == "MSG":

                    send_message(command)

                elif command_name == "BROADCAST":

                    broadcast(command)

                elif command_name == "UPLOAD":

                    upload(command)

                elif command_name == "DOWNLOAD":

                    download(command)

                elif command_name == "SEND":

                    send_file(command)

                elif command_name == "REQUEST":

                    request_file(command)

                elif command_name == "LOGOUT":

                    logout(command)

                elif command_name in (
                    "APPROVE",
                    "DECLINE"
                ):

                    print(
                        "Use Y/N when a file request "
                        "appears."
                    )

                else:
                    send_command(command)
                    response = wait_for_response()
                    display_response(response)
                print(
                    "\nclient> ",
                    end="",
                    flush=True
                )

            elif key == "\b":

                if current_input:

                    current_input = (
                        current_input[:-1]
                    )

                    print(
                        "\b \b",
                        end="",
                        flush=True
                    )

            elif key.isprintable():

                current_input += key

                print(
                    key,
                    end="",
                    flush=True
                )


        else:
            time.sleep(0.05)

def connect_to_server():
    global connection

    client_context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(CERT_FILE)
    )

    client_context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        with socket.create_connection(
            (HOST, PORT)
        ) as raw_socket:

            secure_socket = client_context.wrap_socket(
                raw_socket,
                server_hostname=HOST
            )

        connection = ClientConnection(
            secure_socket
        )

        print(
            f"Secure TLS connection established "
            f"with {HOST}:{PORT}"
        )

        print(
            f"TLS version: "
            f"{secure_socket.version()}"
        )

        return True

    except (OSError, ssl.SSLError) as error:
        print(
            f"Could not establish secure connection: "
            f"{error}"
        )

        return False

def main():

    global running

    CLIENT_STORAGE.mkdir(
        parents=True,
        exist_ok=True
    )

    if not connect_to_server():

        return

    receiver_thread = threading.Thread(
        target=receive_from_server,
        daemon=True
    )

    receiver_thread.start()

    try:

        command_loop()

    finally:

        running = False

        try:

            connection.socket.shutdown(
                socket.SHUT_RDWR
            )

        except OSError:
            pass

        try:

            connection.socket.close()

        except OSError:
            pass

        print(
            "\nClient closed."
        )

if __name__ == "__main__":

    main()