"""
Assignment 2 performance tests for the secure multi-client file-transfer application.

What this script measures:
  Test 1: encrypted private-message request/response RTT.
  Test 2: encrypted broadcast delivery to five concurrent clients.
  Test 3: ten concurrent secure downloads at 100 KB, 1 MB, and 10 MB.

Security behavior:
  - Every connection uses TLS and validates server.crt.
  - Performance accounts use the normal REGISTER/LOGIN protocol.
  - RSA public keys are registered through REGISTER_KEY.
  - Test files are encrypted separately for each user's public key before
    being placed in that user's server_storage directory.
  - Downloaded ciphertext is checked against the server's SHA-256 digest.
  - The ciphertext is decrypted with the user's private key; decrypt_file_bytes()
    also validates the original plaintext digest embedded in the encrypted file.

Important:
  - Run server.py first.
  - Keep this file beside server.py, protocol.py, e2e_crypto.py, and server.crt.
  - The script uses the same test-account password as the original A1 script.
  - If a performance account already has a registered server public key but its
    matching local private key is missing, the script stops rather than silently
    generating a different identity key.
  - Test 3 prepares encrypted test files directly in server_storage. Preparation
    and encryption are excluded from transfer timings; this experiment measures
    secure server-to-client downloads, not upload performance.
"""

import hashlib
import json
import socket
import ssl
import threading
import time
from pathlib import Path

from e2e_crypto import (
    ensure_key_pair,
    load_private_key,
    load_public_key,
    encrypt_message,
    decrypt_message,
    encrypt_file_bytes,
    decrypt_file_bytes,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 5000
CERT_FILE = BASE_DIR / "server.crt"
KEY_REGISTRY_FILE = BASE_DIR / "public_keys.json"
SERVER_STORAGE = BASE_DIR / "server_storage"
PERFORMANCE_DIR = BASE_DIR / "performance_files"
RESULTS_FILE = BASE_DIR / "performance_results_a2.json"

USERS = [
    (f"perf{i:02d}", f"perf{i:02d}123")
    for i in range(1, 11)
]

# Assignment 2 required sizes. Binary units: 1 KB = 1024 bytes.
FILE_SIZES = {
    "100KB": 100 * 1024,
    "1MB": 1024 * 1024,
    "10MB": 10 * 1024 * 1024,
}

CHUNK_SIZE = 64 * 1024
SOCKET_TIMEOUT = 120
MESSAGE_RUNS = 10


# ---------------------------------------------------------------------------
# TCP/TLS framing helpers
# ---------------------------------------------------------------------------

class TestConnection:
    """Line-oriented protocol reader plus exact-size binary payload reader."""

    def __init__(self, sock):
        self.socket = sock
        self.buffer = bytearray()
        self.send_lock = threading.Lock()

    def send_line(self, text):
        data = (text + "\n").encode("utf-8")
        with self.send_lock:
            self.socket.sendall(data)

    def read_line(self):
        while True:
            index = self.buffer.find(b"\n")
            if index >= 0:
                line = bytes(self.buffer[:index])
                del self.buffer[:index + 1]
                return line.decode("utf-8")

            data = self.socket.recv(4096)
            if not data:
                raise ConnectionError("Connection closed by server.")
            self.buffer.extend(data)

    def read_exactly_to_file(self, output_path, size):
        """Read exactly size bytes to disk, retaining any buffered bytes."""
        if size < 0:
            raise ValueError("Negative payload size.")

        digest = hashlib.sha256()
        remaining = size

        with output_path.open("wb") as output:
            # read_line() may already have buffered some binary payload bytes.
            if self.buffer and remaining:
                take = min(len(self.buffer), remaining)
                chunk = bytes(self.buffer[:take])
                del self.buffer[:take]
                output.write(chunk)
                digest.update(chunk)
                remaining -= take

            while remaining:
                chunk = self.socket.recv(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise ConnectionError(
                        f"Connection closed with {remaining} payload bytes missing."
                    )
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)

        return digest.hexdigest()

    def close(self):
        try:
            self.socket.close()
        except OSError:
            pass


def connect():
    """Create a TLS connection that validates the configured server certificate."""
    if not CERT_FILE.is_file():
        raise FileNotFoundError(
            f"Trusted server certificate not found: {CERT_FILE}"
        )

    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(CERT_FILE),
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    raw_socket = socket.create_connection(
        (HOST, PORT),
        timeout=SOCKET_TIMEOUT,
    )

    try:
        secure_socket = context.wrap_socket(
            raw_socket,
            server_hostname=HOST,
        )
        secure_socket.settimeout(SOCKET_TIMEOUT)
        return TestConnection(secure_socket)
    except Exception:
        raw_socket.close()
        raise


def response_name(line):
    parts = line.strip().split()
    return parts[2] if len(parts) >= 3 else ""


def read_response_until(conn, wanted_name):
    """Read responses until the expected response or an error is received."""

    while True:
        line = conn.read_line().strip()

        if not line:
            continue

        parts = line.split()

        if len(parts) < 3:
            continue

        response_code = parts[0]
        status = parts[1].upper()
        response_message = parts[2].upper()

        if response_message == wanted_name.upper():
            return line

        if (
            status == "ERROR"
            or status.endswith(".ERROR")
            or response_code.startswith("4")
            or response_code.startswith("5")
        ):
            raise RuntimeError(
                f"Expected {wanted_name}, "
                f"but server returned: {line}"
            )

def logout_and_close(conn):
    if conn is None:
        return
    try:
        conn.send_line("LOGOUT")
        read_response_until(conn, "LOGOUT_SUCCESSFUL")
    except Exception:
        pass
    conn.close()


# ---------------------------------------------------------------------------
# Account/key preparation
# ---------------------------------------------------------------------------

def load_server_key_registry():
    if not KEY_REGISTRY_FILE.exists():
        return {}
    try:
        with KEY_REGISTRY_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        raise RuntimeError(
            f"Could not read the public-key registry: {KEY_REGISTRY_FILE}"
        )


def register_or_check_account(username, password):
    """Register the account if needed, create/load its local E2E keys, publish key."""
    conn = None
    try:
        conn = connect()
        conn.send_line(f"REGISTER {username} {password}")
        register_response = conn.read_line().strip()
        name = response_name(register_response)

        if name not in ("USER_REGISTERED", "USERNAME_ALREADY_EXISTS"):
            raise RuntimeError(
                f"Could not prepare account {username}: {register_response}"
            )
    finally:
        if conn:
            conn.close()

    user_dir = BASE_DIR / "client_storage" / username
    private_path = user_dir / "keys" / "private.pem"
    public_path = user_dir / "keys" / "public.pem"

    registry = load_server_key_registry()
    server_has_key = username in registry

    # Avoid silently creating a new key identity if the server already trusts
    # a different key and the corresponding local key is absent.
    if server_has_key and not (private_path.is_file() and public_path.is_file()):
        raise RuntimeError(
            f"{username} already has a server-registered public key, but its "
            "matching local key pair is missing. Restore the original private.pem "
            "and public.pem before running this test."
        )

    if private_path.exists() != public_path.exists():
        raise RuntimeError(
            f"Incomplete local key pair for {username}; refusing to overwrite it."
        )

    if not private_path.exists():
        ensure_key_pair(username, password)

    # Authenticate over TLS and register the existing public key. The server
    # accepts an identical key but rejects silent replacement of a different key.
    conn = connect()
    try:
        conn.send_line(f"LOGIN {username} {password}")
        login_response = read_response_until(conn, "LOGIN_SUCCESSFUL")

        public_bytes = public_path.read_bytes()
        import base64
        encoded_key = base64.b64encode(public_bytes).decode("ascii")

        conn.send_line(f"REGISTER_KEY {encoded_key}")
        key_response = conn.read_line().strip()
        key_name = response_name(key_response)

        if key_name != "PUBLIC_KEY_REGISTERED":
            raise RuntimeError(
                f"Could not register/check public key for {username}: {key_response}"
            )
    finally:
        logout_and_close(conn)

    # Confirm local private key can be unlocked with the account password.
    load_private_key(username, password)
    return load_public_key(username)


def ensure_performance_users_and_keys():
    print("\nPreparing performance accounts and E2E keys...")
    public_keys = {}
    for username, password in USERS:
        public_keys[username] = register_or_check_account(username, password)
        print(f"  Ready: {username}")
    return public_keys


# ---------------------------------------------------------------------------
# Test file generation and encrypted server-side fixtures
# ---------------------------------------------------------------------------

def calculate_sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def create_test_file(path, size):
    """Create a deterministic file with exactly size bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)

    if path.is_file() and path.stat().st_size == size:
        print(f"  Exists: {path.name} ({size:,} bytes)")
        return

    print(f"  Creating {path.name} ({size:,} bytes)...")
    pattern = bytes(range(256)) * (CHUNK_SIZE // 256)
    remaining = size

    with path.open("wb") as file:
        while remaining:
            amount = min(len(pattern), remaining)
            file.write(pattern[:amount])
            remaining -= amount

    if path.stat().st_size != size:
        raise RuntimeError(f"Wrong generated size for {path}")


def prepare_encrypted_download_fixtures(public_keys):
    """
    Generate each required plaintext test file and place an E2E-encrypted copy
    in every test user's server storage. Server storage receives ciphertext only.
    """
    PERFORMANCE_DIR.mkdir(parents=True, exist_ok=True)
    prepared = {}

    print("\nPreparing encrypted download fixtures...")
    for label, size in FILE_SIZES.items():
        source_path = PERFORMANCE_DIR / f"performance_{label}.bin"
        create_test_file(source_path, size)
        plaintext = source_path.read_bytes()

        filename = source_path.name
        prepared[label] = {
            "source_path": source_path,
            "original_size": size,
            "filename": filename,
        }

        for username, _password in USERS:
            encrypted = encrypt_file_bytes(plaintext, public_keys[username])
            user_storage = SERVER_STORAGE / username
            user_storage.mkdir(parents=True, exist_ok=True)
            destination = user_storage / filename
            destination.write_bytes(encrypted)

        print(
            f"  {label}: plaintext={size:,} bytes; encrypted fixtures prepared "
            f"for {len(USERS)} users."
        )

    return prepared


# ---------------------------------------------------------------------------
# Test 1 — encrypted private-message RTT
# ---------------------------------------------------------------------------

def test_1_private_message_rtt(public_keys, runs=MESSAGE_RUNS):
    print("\n" + "=" * 70)
    print("TEST 1 — E2E-ENCRYPTED PRIVATE MESSAGE RTT")
    print("=" * 70)

    sender = connect()
    receiver = connect()
    receiver_errors = []
    received_messages = []
    receiver_ready = threading.Event()
    receiver_thread = None

    try:
        sender.send_line(f"LOGIN perf01 {USERS[0][1]}")
        read_response_until(sender, "LOGIN_SUCCESSFUL")
        receiver.send_line(f"LOGIN perf02 {USERS[1][1]}")
        read_response_until(receiver, "LOGIN_SUCCESSFUL")

        receiver_private_key = load_private_key("perf02", USERS[1][1])
        receiver_ready.set()

        def receive_worker():
            try:
                for _ in range(runs):
                    line = receiver.read_line().strip()
                    parts = line.split(maxsplit=2)
                    if len(parts) != 3 or parts[0] != "MESSAGE":
                        continue
                    plaintext = decrypt_message(parts[2], receiver_private_key)
                    received_messages.append(plaintext)
            except Exception as exc:
                receiver_errors.append(str(exc))

        receiver_thread = threading.Thread(target=receive_worker, daemon=True)
        receiver_thread.start()
        receiver_ready.wait(timeout=5)

        timings_ms = []
        for i in range(runs):
            plaintext = f"Assignment2PerformancePrivateMessage{i}"
            encrypted = encrypt_message(plaintext, public_keys["perf02"])

            start = time.perf_counter()
            sender.send_line(f"MSG perf02 {encrypted}")
            read_response_until(sender, "MESSAGE_SENT")
            elapsed_ms = (time.perf_counter() - start) * 1000
            timings_ms.append(elapsed_ms)
            print(f"Run {i + 1:2d}: {elapsed_ms:10.3f} ms")

        receiver_thread.join(timeout=SOCKET_TIMEOUT)
        if receiver_errors:
            raise RuntimeError(f"Private-message receiver failed: {receiver_errors}")
        if len(received_messages) != runs:
            raise RuntimeError(
                f"Expected {runs} encrypted messages, received {len(received_messages)}"
            )

        average = sum(timings_ms) / len(timings_ms)
        print(f"\nAverage request/response RTT: {average:.3f} ms")
        return {
            "average_ms": average,
            "runs_ms": timings_ms,
            "messages_decrypted": len(received_messages),
            "e2e_decryption_success": True,
        }
    finally:
        logout_and_close(sender)
        logout_and_close(receiver)


# ---------------------------------------------------------------------------
# Test 2 — encrypted broadcast to five clients
# ---------------------------------------------------------------------------

def test_2_broadcast_five_clients(public_keys):
    print("\n" + "=" * 70)
    print("TEST 2 — E2E-ENCRYPTED BROADCAST TO FIVE CLIENTS")
    print("=" * 70)

    clients = []
    receiver_errors = []
    receive_times = [None] * 5
    decrypted_messages = [None] * 5
    barrier = threading.Barrier(5)

    try:
        # Connect and authenticate five clients.
        for i in range(1, 6):
            username, password = USERS[i - 1]

            conn = connect()
            conn.send_line(f"LOGIN {username} {password}")
            read_response_until(conn, "LOGIN_SUCCESSFUL")

            clients.append(conn)

        message = "Assignment2PerformanceBroadcast"

        # Prepare a separate encrypted envelope for each recipient.
        envelopes = {
            username: encrypt_message(message, public_keys[username])
            for username, _password in USERS[:5]
        }

        payload = json.dumps(envelopes, separators=(",", ":"))

        # Only clients 1–4 use receiver threads.
        # The main thread is the sole reader of clients[0].
        def receiver_worker(index):
            try:
                barrier.wait(timeout=10)

                line = clients[index].read_line().strip()
                parts = line.split(maxsplit=2)

                if (
                    len(parts) != 3
                    or parts[0] != "BROADCAST_MESSAGE"
                ):
                    raise RuntimeError(
                        f"Unexpected broadcast event for "
                        f"{USERS[index][0]}: {line}"
                    )

                sender_name, envelope = parts[1], parts[2]

                if sender_name != "perf01":
                    raise RuntimeError(
                        f"Unexpected broadcast sender: {sender_name}"
                    )

                private_key = load_private_key(
                    USERS[index][0],
                    USERS[index][1],
                )

                plaintext = decrypt_message(envelope, private_key)

                if plaintext != message:
                    raise RuntimeError(
                        f"Decrypted message mismatch for "
                        f"{USERS[index][0]}"
                    )

                decrypted_messages[index] = plaintext
                receive_times[index] = time.perf_counter()

            except Exception as exc:
                receiver_errors.append((index, str(exc)))

        # Start receivers for clients 2–5 only.
        threads = [
            threading.Thread(
                target=receiver_worker,
                args=(i,),
                daemon=True,
            )
            for i in range(1, 5)
        ]

        for thread in threads:
            thread.start()

        # Release the four receiver threads from the barrier.
        # The fifth participant is the main thread.
        barrier.wait(timeout=10)

        time.sleep(0.2)

        start = time.perf_counter()

        # Send the broadcast from perf01.
        clients[0].send_line(f"BROADCAST {payload}")

        # The server sends the sender its own broadcast event first.
        sender_event = clients[0].read_line().strip()
        parts = sender_event.split(maxsplit=2)

        if (
            len(parts) != 3
            or parts[0] != "BROADCAST_MESSAGE"
        ):
            raise RuntimeError(
                f"Expected sender broadcast event, "
                f"received: {sender_event}"
            )

        sender_name, sender_envelope = parts[1], parts[2]

        if sender_name != "perf01":
            raise RuntimeError(
                f"Unexpected sender in broadcast event: {sender_name}"
            )

        sender_private_key = load_private_key(
            USERS[0][0],
            USERS[0][1],
        )

        sender_plaintext = decrypt_message(
            sender_envelope,
            sender_private_key,
        )

        if sender_plaintext != message:
            raise RuntimeError(
                "Sender could not decrypt its broadcast copy."
            )

        decrypted_messages[0] = sender_plaintext
        receive_times[0] = time.perf_counter()

        # Now read the acknowledgement from the same socket.
        read_response_until(clients[0], "BROADCAST_SENT")
        response_time = time.perf_counter()

        # Wait for the remaining four clients.
        for thread in threads:
            thread.join(timeout=SOCKET_TIMEOUT)

        if any(thread.is_alive() for thread in threads):
            raise RuntimeError(
                "Timed out waiting for broadcast receiver threads."
            )

        if receiver_errors:
            raise RuntimeError(
                f"Broadcast receiver errors: {receiver_errors}"
            )

        if any(value is None for value in receive_times):
            raise RuntimeError(
                "One or more clients did not receive the broadcast."
            )

        if any(value != message for value in decrypted_messages):
            raise RuntimeError(
                "At least one client failed to decrypt the broadcast."
            )

        # Calculate delivery timings.
        delivery_ms = [
            (timestamp - start) * 1000
            for timestamp in receive_times
        ]

        average_delivery_ms = sum(delivery_ms) / len(delivery_ms)
        overall_ms = (max(receive_times) - start) * 1000

        for index, elapsed in enumerate(delivery_ms, start=1):
            print(f"Client {index}: {elapsed:10.3f} ms")

        print(f"\nAverage delivery time: {average_delivery_ms:.3f} ms")
        print(f"All-client completion time: {overall_ms:.3f} ms")
        print(
            "Sender acknowledgement time: "
            f"{(response_time - start) * 1000:.3f} ms"
        )
        print("E2E decryption verification: PASSED")

        return {
            "client_delivery_times_ms": delivery_ms,
            "average_delivery_ms": average_delivery_ms,
            "all_client_completion_ms": overall_ms,
            "sender_acknowledgement_ms": (
                response_time - start
            ) * 1000,
            "clients_decrypted": len(decrypted_messages),
            "e2e_decryption_success": True,
        }

    finally:
        for conn in clients:
            logout_and_close(conn)

# ---------------------------------------------------------------------------
# Test 3 — ten concurrent encrypted file downloads
# ---------------------------------------------------------------------------

def download_worker(index, username, password, filename, expected_original_size, results):
    conn = None
    temporary_ciphertext = PERFORMANCE_DIR / f".{username}_{filename}.cipher.part"

    try:
        conn = connect()
        conn.send_line(f"LOGIN {username} {password}")
        read_response_until(conn, "LOGIN_SUCCESSFUL")

        private_key = load_private_key(username, password)

        end_to_end_start = time.perf_counter()
        conn.send_line(f"DOWNLOAD {filename}")

        found_response = read_response_until(conn, "FILE_FOUND")
        found_parts = found_response.split()
        if len(found_parts) < 4:
            raise RuntimeError(f"Invalid FILE_FOUND response: {found_response}")

        advertised_cipher_size = int(found_parts[3])
        if advertised_cipher_size <= 0:
            raise RuntimeError(f"Invalid encrypted file size: {advertised_cipher_size}")

        # Server event format: FILE server <filename> <cipher_size> <sha256>
        header = conn.read_line().strip()
        header_parts = header.split()
        if len(header_parts) != 5 or header_parts[0] != "FILE":
            raise RuntimeError(f"Invalid file event header: {header}")

        sender, received_filename = header_parts[1], header_parts[2]
        header_size = int(header_parts[3])
        expected_cipher_digest = header_parts[4]

        if sender != "server":
            raise RuntimeError(f"Unexpected download sender: {sender}")
        if received_filename != filename:
            raise RuntimeError(
                f"Unexpected filename: {received_filename} (expected {filename})"
            )
        if header_size != advertised_cipher_size:
            raise RuntimeError(
                f"Size mismatch: FILE_FOUND={advertised_cipher_size}, "
                f"FILE header={header_size}"
            )
        if len(expected_cipher_digest) != 64:
            raise RuntimeError("Invalid SHA-256 digest in file header.")

        transfer_start = time.perf_counter()
        actual_cipher_digest = conn.read_exactly_to_file(
            temporary_ciphertext,
            advertised_cipher_size,
        )
        transfer_end = time.perf_counter()

        if actual_cipher_digest.lower() != expected_cipher_digest.lower():
            raise RuntimeError("Encrypted payload SHA-256 integrity check FAILED.")

        complete_response = read_response_until(conn, "DOWNLOAD_COMPLETE")
        if response_name(complete_response) != "DOWNLOAD_COMPLETE":
            raise RuntimeError(f"Download did not complete: {complete_response}")

        ciphertext = temporary_ciphertext.read_bytes()
        plaintext = decrypt_file_bytes(ciphertext, private_key)

        if len(plaintext) != expected_original_size:
            raise RuntimeError(
                f"Decrypted size mismatch: {len(plaintext)} != {expected_original_size}"
            )

        # decrypt_file_bytes() validates the embedded original SHA-256 and AES-GCM tag.
        output_dir = BASE_DIR / "client_storage" / username / "downloaded"
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / filename
        output_path.write_bytes(plaintext)

        end_to_end_end = time.perf_counter()

        results[index] = {
            "username": username,
            "original_bytes": len(plaintext),
            "ciphertext_bytes": advertised_cipher_size,
            "transfer_seconds": transfer_end - transfer_start,
            "end_to_end_seconds": end_to_end_end - end_to_end_start,
            "ciphertext_sha256_verified": True,
            "plaintext_sha256_and_aead_verified": True,
            "saved_path": str(output_path),
        }

    except Exception as exc:
        results[index] = {
            "username": username,
            "error": str(exc),
        }
    finally:
        temporary_ciphertext.unlink(missing_ok=True)
        if conn:
            logout_and_close(conn)


def test_3_ten_concurrent_downloads(label, fixture):
    print("\n" + "=" * 70)
    print(f"TEST 3 — TEN CONCURRENT SECURE DOWNLOADS: {label}")
    print("=" * 70)

    filename = fixture["filename"]
    original_size = fixture["original_size"]
    results = [None] * len(USERS)
    threads = []

    print("Starting ten TLS clients...")
    wall_start = time.perf_counter()

    for index, (username, password) in enumerate(USERS):
        thread = threading.Thread(
            target=download_worker,
            args=(index, username, password, filename, original_size, results),
            daemon=True,
        )
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join(timeout=SOCKET_TIMEOUT + 300)

    wall_end = time.perf_counter()

    alive = [thread.name for thread in threads if thread.is_alive()]
    if alive:
        raise RuntimeError(f"Download worker threads did not finish: {alive}")
    if any(result is None for result in results):
        raise RuntimeError("At least one download worker did not return a result.")

    errors = [result for result in results if "error" in result]
    if errors:
        raise RuntimeError(f"One or more secure downloads failed: {errors}")

    total_ciphertext_bytes = sum(result["ciphertext_bytes"] for result in results)
    total_original_bytes = sum(result["original_bytes"] for result in results)
    completion_seconds = wall_end - wall_start

    aggregate_cipher_mbps = (
        total_ciphertext_bytes * 8 / completion_seconds / 1_000_000
        if completion_seconds > 0 else 0.0
    )
    aggregate_original_mbps = (
        total_original_bytes * 8 / completion_seconds / 1_000_000
        if completion_seconds > 0 else 0.0
    )

    print("\nIndividual results:")
    for result in results:
        print(
            f"  {result['username']}: "
            f"cipher transfer={result['transfer_seconds']:.3f}s, "
            f"end-to-end={result['end_to_end_seconds']:.3f}s, "
            f"ciphertext={result['ciphertext_bytes']:,} bytes, "
            "integrity=PASS"
        )

    print(f"\nOriginal file size per client: {original_size:,} bytes")
    print(f"Concurrent clients:            {len(USERS)}")
    print(f"Total ciphertext bytes:         {total_ciphertext_bytes:,}")
    print(f"Wall-clock completion time:     {completion_seconds:.3f} s")
    print(f"Aggregate ciphertext throughput:{aggregate_cipher_mbps:10.3f} Mbps")
    print(f"Aggregate plaintext throughput: {aggregate_original_mbps:.3f} Mbps")
    print("Ciphertext SHA-256:             PASS for all clients")
    print("Decryption/original digest:      PASS for all clients")

    return {
        "label": label,
        "original_file_size_bytes_per_client": original_size,
        "clients": len(USERS),
        "total_ciphertext_bytes": total_ciphertext_bytes,
        "total_original_bytes": total_original_bytes,
        "wall_clock_completion_seconds": completion_seconds,
        "aggregate_ciphertext_throughput_mbps": aggregate_cipher_mbps,
        "aggregate_plaintext_throughput_mbps": aggregate_original_mbps,
        "all_ciphertext_digests_verified": True,
        "all_plaintext_integrity_checks_passed": True,
        "client_results": results,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 76)
    print("ASSIGNMENT 2 — SECURE MULTI-CLIENT PERFORMANCE TESTS")
    print("=" * 76)
    print(f"Server: {HOST}:{PORT}")
    print(f"Trusted certificate: {CERT_FILE}")
    print("Required download sizes: 100 KB, 1 MB, 10 MB")
    print()
    input("Start server.py, then press ENTER to begin...")

    public_keys = ensure_performance_users_and_keys()
    fixtures = prepare_encrypted_download_fixtures(public_keys)

    all_results = {
        "metadata": {
            "assignment": "Computer Networks Assignment 2",
            "server": f"{HOST}:{PORT}",
            "tls_minimum_version": "TLSv1.2",
            "file_sizes_bytes": FILE_SIZES,
            "concurrent_download_clients": len(USERS),
            "timings_note": (
                "Test 3 ciphertext throughput uses total received ciphertext bytes "
                "divided by wall-clock time for all concurrent workers. Encryption "
                "and fixture preparation are excluded. End-to-end time includes "
                "download request, ciphertext receipt, digest verification, "
                "decryption, and plaintext integrity verification."
            ),
        },
        "test1_private_message_rtt": test_1_private_message_rtt(public_keys),
        "test2_broadcast_five_clients": test_2_broadcast_five_clients(public_keys),
        "test3_secure_downloads": {},
    }

    for label, fixture in fixtures.items():
        all_results["test3_secure_downloads"][label] = (
            test_3_ten_concurrent_downloads(label, fixture)
        )

    RESULTS_FILE.write_text(
        json.dumps(all_results, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 76)
    print("FINAL ASSIGNMENT 2 PERFORMANCE SUMMARY")
    print("=" * 76)
    print(
        "Test 1 — Private-message average RTT: "
        f"{all_results['test1_private_message_rtt']['average_ms']:.3f} ms"
    )
    print(
        "Test 2 — Broadcast average delivery: "
        f"{all_results['test2_broadcast_five_clients']['average_delivery_ms']:.3f} ms"
    )
    print("\nTest 3 — Ten concurrent secure downloads:")
    for label, result in all_results["test3_secure_downloads"].items():
        print(
            f"  {label:>5}: "
            f"{result['aggregate_ciphertext_throughput_mbps']:.3f} Mbps "
            f"(wall time {result['wall_clock_completion_seconds']:.3f} s)"
        )

    print(f"\nDetailed results saved to: {RESULTS_FILE}")
    print("Use the measured results—not estimates—in the technical report.")


if __name__ == "__main__":
    main()
