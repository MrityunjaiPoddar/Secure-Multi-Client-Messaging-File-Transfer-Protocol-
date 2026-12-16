import os
import socket
import json
from pathlib import Path
import threading

from protocol import RESPONSES

#New Imports
import ssl
import hashlib
import secrets
import base64
import hmac

import logging
from datetime import datetime
from pathlib import Path



BASE_DIR = Path(__file__).resolve().parent
USERS_FILE = BASE_DIR / "users.json"
STORAGE_DIR = BASE_DIR / "server_storage"

#New Path Files
CERT_FILE = BASE_DIR / "server.crt"
KEY_FILE = BASE_DIR / "server.key"
PUBLIC_KEYS_FILE = BASE_DIR / "public_keys.json"

HOST = "127.0.0.1"
PORT = 5000

#Logs
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

session_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
LOG_FILE = LOG_DIR / f"server_{session_timestamp}.log"

logger = logging.getLogger()
logger.setLevel(logging.INFO)

if not logger.handlers:
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Write logs to the session-specific file.
    file_handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8"
    )
    file_handler.setFormatter(formatter)

    # Display the same logs in the terminal.
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

logging.info("Server logging initialized")
logging.info("Session log file: %s", LOG_FILE)


##################################################

registered_users = {}
active_users = {}
client_connections = {}
server_socket = None
users_lock = threading.Lock()

public_keys = {}
def load_public_keys():
    """Load the public-key registry from disk at server startup."""
    global public_keys

    try:
        with open(PUBLIC_KEYS_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, dict):
            raise ValueError("Public-key registry must be a JSON object.")

        # Validate each stored public key before accepting it.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        validated_keys = {}

        for username, key_data in data.items():
            if not isinstance(username, str) or not isinstance(key_data, str):
                raise ValueError("Invalid public-key registry entry.")

            key = serialization.load_pem_public_key(
                key_data.encode("utf-8")
            )

            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
                raise ValueError(f"Invalid RSA public key for {username}.")

            validated_keys[username] = key_data

        public_keys = validated_keys

        logging.info(
            "Loaded %d public keys.",
            len(public_keys),
        )

    except FileNotFoundError:
        public_keys = {}
        save_public_keys()
        logging.info("Created an empty public-key registry.")

    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        # Fail closed rather than silently replacing a corrupt registry.
        logging.critical("Could not load public-key registry: %s", exc)
        raise


def save_public_keys():
    """Persist the current public-key registry to disk."""

    temp_file = PUBLIC_KEYS_FILE.with_suffix(".json.tmp")

    try:
        with open(temp_file, "w", encoding="utf-8") as file:
            json.dump(public_keys, file, indent=4)
            file.flush()
            os.fsync(file.fileno())

        # Replace the registry atomically.
        os.replace(temp_file, PUBLIC_KEYS_FILE)

    finally:
        if temp_file.exists():
            temp_file.unlink()

def handle_register_key(client_socket, username, public_key_data):
    """Register the public key belonging to an authenticated user."""

    # Verify that this socket belongs to the claimed user.
    with users_lock:
        authenticated = active_users.get(username) == client_socket

    if not authenticated:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    # Validate that public-key data was provided.
    if not public_key_data:
        send_response(client_socket, "PUBLIC_KEY_INVALID")
        return

    # Validate the public key.
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        public_key = serialization.load_pem_public_key(
            public_key_data.encode("utf-8")
        )

        # Only accept RSA public keys.
        if not isinstance(public_key, rsa.RSAPublicKey):
            send_response(client_socket, "PUBLIC_KEY_INVALID")
            return

        # Require at least a 3072-bit RSA key.
        if public_key.key_size < 3072:
            send_response(client_socket, "PUBLIC_KEY_INVALID")
            return

    except (ValueError, TypeError):
        send_response(client_socket, "PUBLIC_KEY_INVALID")
        return

    # Register the key without calling send_response() while holding users_lock.
    with users_lock:
        # Recheck authentication in case the connection state changed.
        authenticated = active_users.get(username) == client_socket

        if not authenticated:
            key_conflict = False
            persistence_error = False
        else:
            previous_key = public_keys.get(username)

            # Do not silently replace an existing identity's public key.
            key_conflict = (
                previous_key is not None
                and previous_key != public_key_data
            )

            persistence_error = False

            if not key_conflict:
                public_keys[username] = public_key_data

                try:
                    save_public_keys()
                except OSError as exc:
                    # Roll back the in-memory change if persistence fails.
                    if previous_key is None:
                        public_keys.pop(username, None)
                    else:
                        public_keys[username] = previous_key

                    logging.error(
                        "Could not save public-key registry: %s",
                        exc
                    )
                    persistence_error = True

    # Send responses only after releasing users_lock.
    if not authenticated:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    if key_conflict:
        logging.warning(
            "Rejected public-key replacement for user: %s",
            username
        )
        send_response(client_socket, "PUBLIC_KEY_INVALID")
        return

    if persistence_error:
        send_response(client_socket, "PUBLIC_KEY_INVALID")
        return

    send_response(client_socket, "PUBLIC_KEY_REGISTERED")

def handle_get_public_key(client_socket, username):
    """Return the requested user's public key."""

    with users_lock:
        requester = next(
            (
                active_username
                for active_username, active_socket in active_users.items()
                if active_socket is client_socket
            ),
            None,
        )

        public_key_data = public_keys.get(username)

    # Never call send_response while holding users_lock.
    if requester is None:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    if public_key_data is None:
        send_response(client_socket, "PUBLIC_KEY_NOT_FOUND")
        return

    encoded_key = base64.b64encode(
        public_key_data.encode("utf-8")
    ).decode("ascii")

    send_response(
        client_socket,
        "PUBLIC_KEY_FOUND",
        extra=f"{username} {encoded_key}",
    )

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
    def __init__(self, socket_connection):
        self.socket = socket_connection
        self.buffer = bytearray()
        self.send_lock = threading.Lock()

    def read_line(self):
        while b"\n" not in self.buffer:
            data = self.socket.recv(4096)
            if not data:
                raise ConnectionError("Connection closed.")
            self.buffer.extend(data)

        newline_index = self.buffer.index(b"\n")
        line = bytes(self.buffer[:newline_index])
        del self.buffer[:newline_index + 1]

        return line.decode("utf-8")

    def read_exactly(self, number_of_bytes):
        while len(self.buffer) < number_of_bytes:
            data = self.socket.recv(4096)

            if not data:
                raise ConnectionError("Connection closed during transfer.")

            self.buffer.extend(data)

        data = bytes(self.buffer[:number_of_bytes])
        del self.buffer[:number_of_bytes]

        return data

def load_users():
    """Load registered users from users.json."""

    global registered_users
    if not USERS_FILE.exists():
        registered_users = {}
        return
    try:
        with USERS_FILE.open("r", encoding="utf-8") as file:
            registered_users = json.load(file)
    except (OSError, json.JSONDecodeError):
        print("Could not load users.json.")
        registered_users = {}

def save_users():
    """Save registered users to users.json."""

    try:
        with users_lock:
            with USERS_FILE.open("w", encoding="utf-8") as file:
                json.dump(
                    registered_users,
                    file,
                    indent=4
                )

    except OSError:
        print("Could not save users.json.")

def prepare_storage():
    """Create the server storage directory if necessary."""

    STORAGE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )


def send_response(client_socket, response_name, extra=None):
    code, status, message = RESPONSES[response_name]

    response = f"{code} {status} {message}"

    if extra is not None:
        response += f" {extra}"

    response += "\n"

    with users_lock:
        connection = client_connections.get(client_socket)

    if connection is None:
        return

    with connection.send_lock:
        client_socket.sendall(
            response.encode("utf-8")
        )

def remove_active_user(client_socket):
    """Remove a user's session associated with a socket."""

    username = None

    with users_lock:
        for user, socket_connection in list(active_users.items()):
            if socket_connection is client_socket:
                username = user
                del active_users[user]
                break

    return username


def handle_client(client_socket, client_address):
    """Handle one client connection."""

    connection = ClientConnection(client_socket)
    with users_lock:
            client_connections[client_socket] = connection
            
    logging.info("Client connected: %s", client_address)

    try:
        while True:

            message = connection.read_line().strip()

            if not message:
                send_response(client_socket, "INVALID_REQUEST_FORMAT")
                continue

            logging.info(message)

            command = message.split(maxsplit=1)[0].upper()
            if not command:
                send_response(
                    client_socket,
                    400,
                    "ERROR",
                    "INVALID_REQUEST_FORMAT"
                )
                continue

            if command == "REGISTER":
                # REGISTER <username> <password>
                parts = message.split()
                if len(parts) != 3:

                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )
                    continue

                username = parts[1]
                password = parts[2]
                
                handle_register(
                    client_socket,
                    username,
                    password
                )
            elif command == "LOGIN":
                # LOGIN <username> <password>
                parts = message.split()
                if len(parts) != 3:

                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )

                    continue

                username = parts[1]
                password = parts[2]

                handle_login(
                    client_socket,
                    username,
                    password
                )
            elif command == "LIST":
                # LIST takes no arguments
                parts = message.split()
                if len(parts) != 1:

                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )

                    continue

                handle_list(client_socket)
            elif command == "MSG":
                # MSG <receiver_username> <message>
                parts = message.split(maxsplit=2)
                if len(parts) != 3 or not parts[2].strip():

                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )

                    continue

                receiver_username = parts[1]
                message_body = parts[2]

                handle_msg(
                    client_socket,
                    receiver_username,
                    message_body
                )
            elif command == "BROADCAST":
                # BROADCAST <message>
                parts = message.split(maxsplit=1)
                if len(parts) != 2 or not parts[1].strip():
                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )
                    continue

                message_body = parts[1]
                handle_broadcast(
                    client_socket,
                    message_body
                )
            elif command == "UPLOAD":
                # UPLOAD <filename> <filesize>
                parts = message.split(maxsplit=3)
                if len(parts) != 4:

                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )

                    continue

                filename = parts[1]
                filesize = parts[2]
                expected_digest = parts[3]

                handle_upload(connection, filename, filesize, expected_digest)
            elif command == "DOWNLOAD":
                # DOWNLOAD <filename>
                parts = message.split(maxsplit=1)
                if len(parts) != 2:
                    send_response(client_socket, "INVALID_REQUEST_FORMAT")
                    continue

                filename = parts[1]

                handle_download(connection, filename)
            elif command == "SEND":
                #SEND <receiver_username> <filename>
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(client_socket, "INVALID_REQUEST_FORMAT")
                    continue

                receiver_username = parts[1]
                filename = parts[2]

                handle_send(connection, receiver_username, filename)
            elif command == "REQUEST":
                #REQUEST <username> <filename>
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )
                    continue

                receiver_username = parts[1]
                filename = parts[2]

                handle_request(
                    client_socket,
                    receiver_username,
                    filename
                )
            elif command == "APPROVE":
                #APPROVE <requester> <filename>
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )
                    continue

                requester_username = parts[1]
                filename = parts[2]

                handle_approve(
                    client_socket,
                    requester_username,
                    filename
                )
            elif command == "DECLINE":
                #DECLINE <requester> <filename>
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(
                        client_socket,
                        "INVALID_REQUEST_FORMAT"
                    )
                    continue

                requester_username = parts[1]
                filename = parts[2]

                handle_decline(
                    client_socket,
                    requester_username,
                    filename
                )
            elif command == "REGISTER_KEY":
                import base64

                parts = message.split(maxsplit=1)

                if len(parts) != 2:
                    send_response(client_socket, "INVALID_REQUEST_FORMAT")
                    continue

                try:
                    public_key_data = base64.b64decode(
                        parts[1],
                        validate=True,
                    ).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    send_response(client_socket, "PUBLIC_KEY_INVALID")
                    continue

                with users_lock:
                    username = next(
                        (
                            user
                            for user, sock in active_users.items()
                            if sock == client_socket
                        ),
                        None,
                    )

                if username is None:
                    send_response(client_socket, "NOT_LOGGED_IN")
                    continue

                handle_register_key(
                    client_socket,
                    username,
                    public_key_data,
                )
            elif command == "GET_PUBLIC_KEY":
                parts = message.split()

                if len(parts) != 2:
                    send_response(client_socket, "INVALID_REQUEST_FORMAT")
                    continue

                handle_get_public_key(
                    client_socket,
                    parts[1],
                )
            elif command == "LOGOUT":
                parts = message.split()
                if len(parts) != 1:
                    send_response(client_socket, "INVALID_REQUEST_FORMAT")
                    continue

                handle_logout(client_socket)
            else:
                send_response(
                    client_socket,
                    "INVALID_COMMAND"
                )
    except (ConnectionResetError, ConnectionError):
        print(
            f"Connection lost: {client_address}"
        )

    finally:
        username = remove_active_user(client_socket)

        with users_lock:
            client_connections.pop(client_socket, None)

        try:
            client_socket.close()
        except OSError:
            pass

        if username is not None:
            print(
                f"User disconnected: {username} "
                f"({client_address})"
            )
        else:
            print(
                f"Client disconnected: {client_address}"
            )

def valid_credentials(username, password):
    """Check whether username and password have valid format."""

    if not username:
        return False

    if not password:
        return False

    if any(char.isspace() for char in username):
        return False

    if any(char.isspace() for char in password):
        return False

    return True

def hash_password(password):
    """Create a salted scrypt password hash."""

    salt = secrets.token_bytes(16)

    derived_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32
    )

    salt_text = base64.b64encode(salt).decode("ascii")
    hash_text = base64.b64encode(derived_key).decode("ascii")

    return f"scrypt${salt_text}${hash_text}"

def verify_password(password, stored_value):
    """Verify a password against its stored scrypt hash."""

    try:
        algorithm, salt_text, hash_text = stored_value.split("$")

        if algorithm != "scrypt":
            return False

        salt = base64.b64decode(
            salt_text,
            validate=True
        )

        expected_hash = base64.b64decode(
            hash_text,
            validate=True
        )

        if len(salt) != 16 or len(expected_hash) != 32:
            return False

        actual_hash = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32
        )

        return hmac.compare_digest(
            actual_hash,
            expected_hash
        )

    except (ValueError, TypeError):
        return False
    
def handle_register(client_socket, username, password):
    """Handle a REGISTER request."""

    with users_lock:
        session_active = client_socket in active_users.values()

    if session_active:
        send_response(
            client_socket,
            "USER_SESSION_ACTIVE"
        )
        return

    if not valid_credentials(username, password):
        send_response(
            client_socket,
            "INVALID_CREDENTIAL_FORMAT"
        )
        return

    with users_lock:
        username_exists = username in registered_users

        if not username_exists:
            registered_users[username] = hash_password(password)

    if username_exists:
        send_response(
            client_socket,
            "USERNAME_ALREADY_EXISTS"
        )
        return

    save_users()

    send_response(
        client_socket,
        "USER_REGISTERED"
    )

def handle_login(client_socket, username, password):
    """Handle a LOGIN request using password-hash verification."""

    with users_lock:
        session_active = client_socket in active_users.values()

    if session_active:
        send_response(
            client_socket,
            "USER_SESSION_ACTIVE"
        )
        return

    with users_lock:
        stored_value = registered_users.get(username)

        if stored_value is None:
            login_result = "USER_NOT_FOUND"

        elif not verify_password(password, stored_value):
            login_result = "INVALID_PASSWORD"

        elif username in active_users:
            login_result = "USER_ALREADY_ONLINE"

        else:
            active_users[username] = client_socket
            login_result = "LOGIN_SUCCESSFUL"

    send_response(
        client_socket,
        login_result
    )

def handle_list(client_socket):
    """Handle a LIST request."""

    with users_lock:
        logged_in = client_socket in active_users.values()

    if not logged_in:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    with users_lock:
        usernames = list(active_users.keys())

    extra = f"{len(usernames)} {' '.join(usernames)}"

    send_response(
        client_socket,
        "ACTIVE_USERS",
        extra
    )

def send_event(client_socket, event):
    """Send a server-initiated event to a client."""

    event += "\n"

    with users_lock:
        connection = client_connections.get(client_socket)

    if connection is None:
        return

    with connection.send_lock:
        client_socket.sendall(
            event.encode("utf-8")
        )

def get_username_from_socket(client_socket):
    """Return the username associated with a client socket."""

    with users_lock:
        for username, socket_connection in active_users.items():

            if socket_connection is client_socket:
                return username

    return None

def get_connection(client_socket):
    """Return the ClientConnection associated with a socket."""

    with users_lock:
        return client_connections.get(client_socket)
    
def handle_msg(client_socket, receiver_username, message):
    """Handle a private text message."""

    with users_lock:
        sender_logged_in = client_socket in active_users.values()

    if not sender_logged_in:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    sender_username = get_username_from_socket(
        client_socket
    )

    if sender_username is None:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    with users_lock:

        if sender_username not in registered_users:
            receiver_socket = None
            sender_invalid = True

        elif receiver_username not in registered_users:
            receiver_socket = None
            sender_invalid = False

        else:
            receiver_socket = active_users.get(receiver_username)
            sender_invalid = False

    if sender_invalid:
        send_response(
            client_socket,
            "USER_NOT_FOUND"
        )
        return

    if receiver_username not in registered_users:
        send_response(
            client_socket,
            "USER_NOT_FOUND"
        )
        return

    if receiver_socket is None:
        send_response(
            client_socket,
            "USER_OFFLINE"
        )
        return

    event = (
        f"MESSAGE {sender_username} {message}"
    )

    try:

        send_event(
            receiver_socket,
            event
        )

    except (BrokenPipeError, ConnectionResetError, OSError):

        send_response(
            client_socket,
            "MESSAGE_DELIVERY_FAILED"
        )

        return

    send_response(
        client_socket,
        "MESSAGE_SENT"
    )

def handle_broadcast(client_socket, message):
    """Relay a recipient-specific encrypted broadcast."""

    with users_lock:
        sender_username = next(
            (
                username
                for username, sock in active_users.items()
                if sock is client_socket
            ),
            None,
        )

        active_recipients = dict(active_users)

    if sender_username is None:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    try:
        encrypted_messages = json.loads(message)

        if not isinstance(encrypted_messages, dict):
            raise ValueError("Broadcast payload must be a JSON object.")

        if not encrypted_messages:
            raise ValueError("Broadcast payload is empty.")

        # Every active user must have a corresponding encrypted envelope.
        missing_recipients = (
            set(active_recipients.keys())
            - set(encrypted_messages.keys())
        )

        if missing_recipients:
            send_response(
                client_socket,
                "INVALID_MESSAGE",
            )
            return

        # Each recipient receives only their own envelope.
        for username, receiver_socket in active_recipients.items():
            envelope = encrypted_messages[username]

            if not isinstance(envelope, str):
                send_response(
                    client_socket,
                    "INVALID_MESSAGE",
                )
                return

            event = (
                f"BROADCAST_MESSAGE {sender_username} {envelope}"
            )

            send_event(receiver_socket, event)

    except (ValueError, TypeError, KeyError):
        send_response(client_socket, "INVALID_MESSAGE")
        return

    except (BrokenPipeError, ConnectionResetError, OSError):
        send_response(
            client_socket,
            "BROADCAST_DELIVERY_FAILED",
        )
        return

    send_response(client_socket, "BROADCAST_SENT")

def valid_filename(filename):
    """Check whether a filename is safe to store."""

    if not filename:
        return False

    path = Path(filename)

    if path.name != filename:
        return False

    if filename in {".", ".."}:
        return False

    return True

def valid_filesize(filesize):
    """Check whether a filesize is valid."""

    try:
        filesize = int(filesize)

    except ValueError:
        return False

    return filesize >= 0

def handle_upload(connection, filename, filesize, expected_digest):
    """Receive and verify an uploaded file."""

    client_socket = connection.socket

    with users_lock:
        logged_in = client_socket in active_users.values()

    if not logged_in:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    username = get_username_from_socket(client_socket)

    if username is None:
        send_response(client_socket, "NOT_LOGGED_IN")
        return

    if not valid_filename(filename):
        send_response(client_socket, "INVALID_FILENAME")
        return

    if not valid_filesize(filesize):
        send_response(client_socket, "INVALID_FILESIZE")
        return

    filesize = int(filesize)

    if (
        len(expected_digest) != 64
        or any(c not in "0123456789abcdef" for c in expected_digest.lower())
    ):
        send_response(client_socket, "INVALID_REQUEST_FORMAT")
        return

    user_storage = STORAGE_DIR / username

    try:
        user_storage.mkdir(parents=True, exist_ok=True)
    except OSError:
        send_response(client_socket, "FILE_STORAGE_FAILED")
        return

    file_path = user_storage / filename
    temporary_path = user_storage / f".{filename}.uploading"

    send_response(client_socket, "READY_TO_RECEIVE")

    digest = hashlib.sha256()

    try:
        remaining = filesize

        with temporary_path.open("wb") as file:
            while remaining > 0:
                data = connection.read_exactly(
                    min(64 * 1024, remaining)
                )

                file.write(data)
                digest.update(data)
                remaining -= len(data)

        actual_digest = digest.hexdigest()

        if actual_digest.lower() != expected_digest.lower():
            temporary_path.unlink(missing_ok=True)
            send_response(client_socket, "INTEGRITY_CHECK_FAILED")
            return

        temporary_path.replace(file_path)

    except (OSError, ConnectionError):
        temporary_path.unlink(missing_ok=True)
        send_response(client_socket, "FILE_TRANSFER_FAILED")
        return

    send_response(client_socket, "FILE_UPLOADED")

def handle_download(connection, filename):
    """Handle Download Checks and Logic"""

    client_socket = connection.socket

    with users_lock:
        logged_in = client_socket in active_users.values()

    if not logged_in:

        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )

        return

    username = get_username_from_socket(
        client_socket
    )

    if username is None:

        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )

        return

    if not valid_filename(filename):

        send_response(
            client_socket,
            "INVALID_FILENAME"
        )

        return

    file_path = (
        STORAGE_DIR
        / username
        / filename
    )

    if not file_path.is_file():

        send_response(
            client_socket,
            "FILE_NOT_FOUND"
        )

        return

    try:

        filesize = file_path.stat().st_size
        expected_digest = calculate_sha256(file_path)

    except OSError:

        send_response(
            client_socket,
            "FILE_TRANSFER_FAILED"
        )

        return
    send_response(
        client_socket,
        "FILE_FOUND",
        filesize
    )

    try:

        with connection.send_lock:

            event = (
                f"FILE server "
                f"{filename} "
                f"{filesize} "
                f"{expected_digest}\n"
            )

            client_socket.sendall(
                event.encode("utf-8")
            )

            with file_path.open("rb") as file:

                while True:

                    data = file.read(4096)

                    if not data:
                        break

                    client_socket.sendall(data)


    except (
        OSError,
        BrokenPipeError,
        ConnectionResetError
    ):

        print(
            f"Download failed for "
            f"{username}/{filename}"
        )

        return


    try:

        send_response(
            client_socket,
            "DOWNLOAD_COMPLETE"
        )

    except (
        BrokenPipeError,
        ConnectionResetError,
        OSError
    ):

        print(
            f"Could not send download completion "
            f"for {filename}"
        )

def handle_send_from_server(
    sender_socket,
    receiver_socket,
    sender_username,
    filename,
    file_path
):
    """Send a file already stored on the server to another client."""

    try:
        filesize = file_path.stat().st_size
        expected_digest = calculate_sha256(file_path)

    except OSError:
        send_response(
            sender_socket,
            "FILE_TRANSFER_FAILED"
        )
        return
    with users_lock:
        receiver_connection = client_connections.get(receiver_socket)

    if receiver_connection is None:
        send_response(
            sender_socket,
            "FILE_TRANSFER_FAILED"
        )
        return

    try:

        with receiver_connection.send_lock:
            event = (
                f"FILE {sender_username} "
                f"{filename} {filesize} {expected_digest}\n"
            )

            receiver_socket.sendall(
                event.encode("utf-8")
            )

            with file_path.open("rb") as file:

                while True:

                    data = file.read(4096)

                    if not data:
                        break

                    receiver_socket.sendall(data)

    except (OSError, BrokenPipeError, ConnectionResetError):
        send_response(
            sender_socket,
            "FILE_TRANSFER_FAILED"
        )
        return

    send_response(
        sender_socket,
        "FILE_SENT"
    )

def handle_send_from_client(
    connection,
    receiver_socket,
    sender_username,
    filename
):
    """Receive a file from the sender and relay it to the receiver."""

    sender_socket = connection.socket

    send_response(
        sender_socket,
        "READY_TO_RECEIVE"
    )

    try:

        header = connection.read_line().strip()

        parts = header.split()

        if len(parts) != 3 or parts[0] != "FILE":
            send_response(
                sender_socket,
                "INVALID_REQUEST_FORMAT"
            )
            return

        try:
            filesize = int(parts[1])

        except ValueError:
            send_response(
                sender_socket,
                "INVALID_FILESIZE"
            )
            return
        expected_digest = parts[2].lower()
        if filesize < 0:
            send_response(
                sender_socket,
                "INVALID_FILESIZE"
            )
            return
        if (
            len(expected_digest) != 64
            or any(c not in "0123456789abcdef" for c in expected_digest)
        ):
            send_response(sender_socket, "INVALID_REQUEST_FORMAT")
            return
        receiver_connection = get_connection(receiver_socket)

        if receiver_connection is None:
            send_response(
                sender_socket,
                "FILE_TRANSFER_FAILED"
            )
            return

        with receiver_connection.send_lock:

            event = (
                f"FILE {sender_username} "
                f"{filename} {filesize} {expected_digest}\n"
            )

            receiver_socket.sendall(
                event.encode("utf-8")
            )

            remaining = filesize
            digest = hashlib.sha256()
            while remaining > 0:

                chunk_size = min(4096, remaining)

                data = connection.read_exactly(
                    chunk_size
                )
                digest.update(data)
                receiver_socket.sendall(data)

                remaining -= len(data)

            actual_digest = digest.hexdigest()

            if actual_digest != expected_digest:
                send_response(
                    sender_socket,
                    "INTEGRITY_CHECK_FAILED"
                )
                return
    except (
        ConnectionError,
        BrokenPipeError,
        ConnectionResetError,
        OSError
    ):

        send_response(
            sender_socket,
            "FILE_TRANSFER_FAILED"
        )
        return

    send_response(
        sender_socket,
        "FILE_SENT"
    )

def handle_send(connection, receiver_username, filename):

    sender_socket = connection.socket

    with users_lock:
        sender_logged_in = sender_socket in active_users.values()

    if not sender_logged_in:
        send_response(sender_socket, "NOT_LOGGED_IN")
        return

    sender_username = get_username_from_socket(sender_socket)

    if sender_username is None:
        send_response(sender_socket, "NOT_LOGGED_IN")
        return

    with users_lock:
        sender_exists = sender_username in registered_users

    if not sender_exists:
        send_response(
            sender_socket,
            "USER_NOT_FOUND"
        )
        return

    with users_lock:
        receiver_exists = receiver_username in registered_users

    if not receiver_exists:
        send_response(sender_socket, "USER_NOT_FOUND")
        return

    if not valid_filename(filename):
        send_response(sender_socket, "INVALID_FILENAME")
        return

    with users_lock:
        receiver_socket = active_users.get(receiver_username)

    if receiver_socket is None:
        send_response(sender_socket, "USER_OFFLINE")
        return

    file_path = STORAGE_DIR / sender_username / filename

    handle_send_from_client(
        connection,
        receiver_socket,
        sender_username,
        filename
    )

def handle_request(client_socket, receiver_username, filename):
    """Request a file from another client"""

    with users_lock:
        requester_username = None

        for username, socket_connection in active_users.items():
            if socket_connection is client_socket:
                requester_username = username
                break

    if requester_username is None:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    if not valid_filename(filename):
        send_response(
            client_socket,
            "INVALID_FILENAME"
        )
        return

    with users_lock:
        receiver_exists = receiver_username in registered_users
        receiver_socket = active_users.get(receiver_username)

    if not receiver_exists:
        send_response(
            client_socket,
            "USER_NOT_FOUND"
        )
        return

    if receiver_socket is None:
        send_response(
            client_socket,
            "USER_OFFLINE"
        )
        return

    event = (
        f"FILE_REQUEST "
        f"{requester_username} "
        f"{filename}"
    )

    try:
        send_event(
            receiver_socket,
            event
        )
    except OSError:
        send_response(
            client_socket,
            "MESSAGE_DELIVERY_FAILED"
        )
        return

    send_response(
        client_socket,
        "REQUEST_SENT"
    )

def handle_approve(client_socket, requester_username, filename):
    """Approve file request"""

    with users_lock:
        receiver_username = None

        for username, socket_connection in active_users.items():
            if socket_connection is client_socket:
                receiver_username = username
                break

    if receiver_username is None:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    if not valid_filename(filename):
        send_response(
            client_socket,
            "INVALID_FILENAME"
        )
        return

    with users_lock:
        requester_exists = requester_username in registered_users
        requester_socket = active_users.get(requester_username)

    if not requester_exists:
        send_response(
            client_socket,
            "USER_NOT_FOUND"
        )
        return

    if requester_socket is None:
        send_response(
            client_socket,
            "USER_OFFLINE"
        )
        return
    
    file_path = (
        STORAGE_DIR
        / receiver_username
        / filename
    )

    if not file_path.is_file():
        send_response(
            requester_socket,
            "FILE_NOT_FOUND_ON_SERVER"
        )
        return

    try:
        filesize = file_path.stat().st_size
        expected_digest = calculate_sha256(file_path)
        requester_connection = get_connection(
            requester_socket
        )

        if requester_connection is None:
            send_response(
                client_socket,
                "FILE_TRANSFER_FAILED"
            )
            return

        with requester_connection.send_lock:

            header = (
                f"FILE "
                f"{receiver_username} "
                f"{filename} "
                f"{filesize} "
                f"{expected_digest}\n"
            )

            requester_socket.sendall(
                header.encode("utf-8")
            )

            with file_path.open("rb") as file:
                while True:
                    chunk = file.read(4096)

                    if not chunk:
                        break

                    requester_socket.sendall(chunk)

    except (OSError, ConnectionError):
        send_response(
            requester_socket,
            "FILE_TRANSFER_FAILED"
        )

def handle_decline(client_socket, requester_username, filename):
    """Decline file request"""

    with users_lock:
        receiver_username = None

        for username, socket_connection in active_users.items():
            if socket_connection is client_socket:
                receiver_username = username
                break

    if receiver_username is None:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    if not valid_filename(filename):
        send_response(
            client_socket,
            "INVALID_FILENAME"
        )
        return

    with users_lock:
        requester_exists = requester_username in registered_users
        requester_socket = active_users.get(requester_username)

    if not requester_exists:
        send_response(
            client_socket,
            "USER_NOT_FOUND"
        )
        return

    if requester_socket is None:
        send_response(
            client_socket,
            "USER_OFFLINE"
        )
        return

    send_response(
        requester_socket,
        "REQUEST_DECLINED"
    )

def handle_logout(client_socket):
    """Handle a LOGOUT request."""

    with users_lock:

        username = None

        for user, socket_connection in active_users.items():

            if socket_connection is client_socket:
                username = user
                break

        if username is not None:
            del active_users[username]

    if username is None:
        send_response(
            client_socket,
            "NOT_LOGGED_IN"
        )
        return

    send_response(
        client_socket,
        "LOGOUT_SUCCESSFUL"
    )

    print(f"User logged out: {username}")

#New TLS Handling function
def handle_tls_client(
    server_context,
    raw_socket,
    client_address
):
    try:
        secure_socket = server_context.wrap_socket(
            raw_socket,
            server_side=True
        )

        print(
            f"TLS connection established: "
            f"{client_address}"
        )

        handle_client(
            secure_socket,
            client_address
        )

    except (ssl.SSLError, OSError) as error:
        print(
            f"TLS connection failed for "
            f"{client_address}: {error}"
        )

        try:
            raw_socket.close()
        except OSError:
            pass


def start_server():
    global server_socket

    load_users()
    prepare_storage()
    load_public_keys()

    print(
        f"Loaded {len(registered_users)} registered users."
    )
    print(
        f"Storage directory: {STORAGE_DIR}"
    )

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server_socket.bind(
        (HOST, PORT)
    )

    server_socket.listen()

    print(
        f"Server listening on {HOST}:{PORT}"
    )
    print("Waiting for clients...")

    #New TLS Context
    server_context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER
    )

    server_context.minimum_version = ssl.TLSVersion.TLSv1_2

    server_context.load_cert_chain(
        certfile=str(CERT_FILE),
        keyfile=str(KEY_FILE)
    )

    try:
        #New loop to handle tls connections
        while True:
            raw_socket, client_address = server_socket.accept()
            client_thread = threading.Thread(
                target=handle_tls_client,
                args=(
                    server_context,
                    raw_socket,
                    client_address
                ),
                daemon=True
            )

            client_thread.start()
    except KeyboardInterrupt:
        print("\nServer shutdown requested.")
    finally:
        shutdown_server()

def shutdown_server():
    """Cleanly shut down the server."""

    global server_socket

    save_users()

    with users_lock:
        client_sockets = list(active_users.values())
        active_users.clear()

    for client_socket in client_sockets:

        try:
            client_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

        try:
            client_socket.close()
        except OSError:
            pass

    if server_socket is not None:

        try:
            server_socket.close()
        except OSError:
            pass

        server_socket = None

    print("Server shut down cleanly.")

if __name__ == "__main__":
    start_server()