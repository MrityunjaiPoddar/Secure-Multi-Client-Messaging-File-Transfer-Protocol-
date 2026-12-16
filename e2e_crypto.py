
"""
e2e_crypto.py

Client-side key management for end-to-end encryption.
"""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
)

import os
import base64
import json
import hashlib
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


# Base directory for client-side storage.
BASE_DIR = Path(__file__).resolve().parent
CLIENT_STORAGE = BASE_DIR / "client_storage"

def initialize_user_storage(username, private_key_password):
    """
    Initialize local storage and encryption keys for a newly
    registered user.

    Returns:
        Dictionary containing storage directories and key paths.
    """

    directories = get_user_directories(username)

    private_key_path, public_key_path = ensure_key_pair(
        username,
        private_key_password,
    )

    directories["private_key"] = private_key_path
    directories["public_key"] = public_key_path

    return directories


def get_user_directories(username):
    """
    Create and return the storage directories for a user.

    Structure:
        client_storage/<username>/
            downloaded/
            received/
            keys/
    """

    if not username or not username.replace("_", "").isalnum():
        raise ValueError("Invalid username.")

    user_dir = CLIENT_STORAGE / username

    downloaded_dir = user_dir / "downloaded"
    received_dir = user_dir / "received"
    keys_dir = user_dir / "keys"

    downloaded_dir.mkdir(parents=True, exist_ok=True)
    received_dir.mkdir(parents=True, exist_ok=True)
    keys_dir.mkdir(parents=True, exist_ok=True)

    return {
        "user_dir": user_dir,
        "downloaded": downloaded_dir,
        "received": received_dir,
        "keys": keys_dir,
    }


def ensure_key_pair(username, password):
    """
    Generate an RSA-3072 key pair if one does not exist.

    The private key is encrypted with a password before storage.
    Existing keys are never silently overwritten.
    """

    if not password:
        raise ValueError("A non-empty private-key password is required.")

    directories = get_user_directories(username)
    keys_dir = directories["keys"]

    private_key_path = keys_dir / "private.pem"
    public_key_path = keys_dir / "public.pem"

    if private_key_path.exists() or public_key_path.exists():
        if private_key_path.exists() and public_key_path.exists():
            return private_key_path, public_key_path

        raise RuntimeError(
            "Incomplete key pair found. "
            "Do not automatically overwrite existing keys."
        )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    encrypted_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(
            password.encode("utf-8")
        ),
    )

    public_key = private_key.public_key()

    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    try:
        with open(private_key_path, "xb") as file:
            file.write(encrypted_private_key)

        with open(public_key_path, "xb") as file:
            file.write(public_key_bytes)

    except Exception:
        private_key_path.unlink(missing_ok=True)
        public_key_path.unlink(missing_ok=True)
        raise

    return private_key_path, public_key_path


def load_private_key(username, password):
    """Load a user's encrypted private key."""

    directories = get_user_directories(username)
    private_key_path = directories["keys"] / "private.pem"

    if not private_key_path.exists():
        raise FileNotFoundError(
            f"No private key found for user {username!r}."
        )

    with open(private_key_path, "rb") as file:
        private_key_data = file.read()

    return serialization.load_pem_private_key(
        private_key_data,
        password=password.encode("utf-8"),
    )


def load_public_key(username):
    """Load a user's public key from local storage."""

    directories = get_user_directories(username)
    public_key_path = directories["keys"] / "public.pem"

    if not public_key_path.exists():
        raise FileNotFoundError(
            f"No public key found for user {username!r}."
        )

    with open(public_key_path, "rb") as file:
        public_key_data = file.read()

    return serialization.load_pem_public_key(public_key_data)

def encrypt_message(plaintext, recipient_public_key):
    """
    Encrypt a message using AES-256-GCM and encrypt the AES key
    using the recipient's RSA public key.

    Returns a JSON envelope containing the encrypted AES key,
    nonce, and ciphertext.
    """

    if not isinstance(plaintext, str):
        raise TypeError("Message must be a string.")

    # Generate a fresh AES-256 key for this message.
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)

    # AES-GCM requires a unique nonce for each encryption under a key.
    nonce = os.urandom(12)

    # Encrypt the plaintext and authenticate the ciphertext.
    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        None
    )

    # Encrypt the AES key using the recipient's RSA public key.
    encrypted_aes_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Encode binary values so the envelope can travel over TCP as text.
    envelope = {
        "version": 1,
        "algorithm": "RSA-OAEP-SHA256+A256GCM",
        "key": base64.b64encode(encrypted_aes_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii")
    }

    return json.dumps(envelope, separators=(",", ":"))


def decrypt_message(envelope_json, private_key):
    """
    Decrypt an encrypted message envelope using the recipient's
    RSA private key and AES-256-GCM.
    """

    if not isinstance(envelope_json, str):
        raise TypeError("Encrypted envelope must be a string.")

    envelope = json.loads(envelope_json)

    # Validate the envelope format.
    if not isinstance(envelope, dict):
        raise ValueError("Invalid encrypted message envelope.")

    if envelope.get("version") != 1:
        raise ValueError("Unsupported encrypted message version.")

    if envelope.get("algorithm") != "RSA-OAEP-SHA256+A256GCM":
        raise ValueError("Unsupported encryption algorithm.")

    try:
        encrypted_aes_key = base64.b64decode(
            envelope["key"],
            validate=True
        )
        nonce = base64.b64decode(
            envelope["nonce"],
            validate=True
        )
        ciphertext = base64.b64decode(
            envelope["ciphertext"],
            validate=True
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Invalid encrypted message encoding.") from exc

    if len(nonce) != 12:
        raise ValueError("Invalid AES-GCM nonce.")

    # Recover the AES key using the recipient's private key.
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # AES-GCM verifies the authentication tag during decryption.
    aesgcm = AESGCM(aes_key)

    plaintext_bytes = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext_bytes.decode("utf-8")


FILE_MAGIC = b"E2EF1"


def encrypt_file_bytes(file_data, recipient_public_key):
    """
    Encrypt file bytes using AES-256-GCM.
    Encrypt the AES key using the recipient's RSA public key.

    Returns:
        A binary container containing metadata and ciphertext.
    """

    if not isinstance(file_data, bytes):
        raise TypeError("File data must be bytes.")

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    aesgcm = AESGCM(aes_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        file_data,
        None,
    )

    encrypted_aes_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    metadata = {
        "version": 1,
        "algorithm": "RSA-OAEP-SHA256+A256GCM",
        "encrypted_key": base64.b64encode(
            encrypted_aes_key
        ).decode("ascii"),
        "nonce": base64.b64encode(
            nonce
        ).decode("ascii"),
        "original_size": len(file_data),
        "original_sha256": hashlib.sha256(
            file_data
        ).hexdigest(),
    }

    metadata_bytes = json.dumps(
        metadata,
        separators=(",", ":"),
    ).encode("utf-8")

    # Container format:
    # magic | 4-byte metadata length | metadata | ciphertext

    return (
        FILE_MAGIC
        + struct.pack(">I", len(metadata_bytes))
        + metadata_bytes
        + ciphertext
    )


def decrypt_file_bytes(encrypted_data, private_key):
    """
    Decrypt an encrypted file container.

    Verifies AES-GCM authentication and the original
    file's SHA-256 digest.

    Returns:
        Original plaintext file bytes.
    """

    if not isinstance(encrypted_data, bytes):
        raise TypeError("Encrypted file must be bytes.")

    minimum_size = len(FILE_MAGIC) + 4

    if len(encrypted_data) < minimum_size:
        raise ValueError("Encrypted file is too short.")

    if not encrypted_data.startswith(FILE_MAGIC):
        raise ValueError("Invalid encrypted file format.")

    offset = len(FILE_MAGIC)

    metadata_length = struct.unpack(
        ">I",
        encrypted_data[offset:offset + 4],
    )[0]

    offset += 4

    if metadata_length == 0:
        raise ValueError("Invalid metadata length.")

    metadata_end = offset + metadata_length

    if metadata_end > len(encrypted_data):
        raise ValueError("Incomplete encrypted file metadata.")

    metadata = json.loads(
        encrypted_data[offset:metadata_end].decode("utf-8")
    )

    if metadata.get("version") != 1:
        raise ValueError("Unsupported encrypted file version.")

    if metadata.get("algorithm") != "RSA-OAEP-SHA256+A256GCM":
        raise ValueError("Unsupported encryption algorithm.")

    try:
        encrypted_aes_key = base64.b64decode(
            metadata["encrypted_key"],
            validate=True,
        )

        nonce = base64.b64decode(
            metadata["nonce"],
            validate=True,
        )

        expected_digest = metadata["original_sha256"]
        original_size = metadata["original_size"]

    except (KeyError, ValueError, TypeError) as error:
        raise ValueError(
            "Invalid encrypted file metadata."
        ) from error

    if len(nonce) != 12:
        raise ValueError("Invalid AES-GCM nonce.")

    ciphertext = encrypted_data[metadata_end:]

    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    plaintext = AESGCM(aes_key).decrypt(
        nonce,
        ciphertext,
        None,
    )

    if len(plaintext) != original_size:
        raise ValueError(
            "Original file size verification failed."
        )

    actual_digest = hashlib.sha256(
        plaintext
    ).hexdigest()

    if actual_digest != expected_digest:
        raise ValueError(
            "Original file SHA-256 verification failed."
        )

    return plaintext