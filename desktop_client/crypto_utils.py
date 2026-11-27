"""
crypto_utils.py — RSA-2048 key generation and loading utilities.

Sub-Step 2.2: Key-pair management only.
Decryption and payload validation will be added in a later sub-step.
"""

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


# ── Default key paths (relative to this file's directory) ───────────────────
_BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PRIVATE_KEY_PATH = _BASE_DIR / "private_key.pem"
DEFAULT_PUBLIC_KEY_PATH = _BASE_DIR / "public_key.pem"


def generate_key_pair(
    private_path: Path = DEFAULT_PRIVATE_KEY_PATH,
    public_path: Path = DEFAULT_PUBLIC_KEY_PATH,
) -> None:
    """
    Generate a 2048-bit RSA key pair and write both PEM files to disk.

    - Private key: PKCS8 format, no encryption (stored locally, gitignored).
    - Public key: SubjectPublicKeyInfo (SPKI) format, to be embedded in the mobile client.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # ── Write private key ───────────────────────────────────────────────
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_path.write_bytes(private_pem)

    # ── Write public key ────────────────────────────────────────────────
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_path.write_bytes(public_pem)


def ensure_keys_exist(
    private_path: Path = DEFAULT_PRIVATE_KEY_PATH,
    public_path: Path = DEFAULT_PUBLIC_KEY_PATH,
) -> None:
    """
    Check whether both key files exist. If either is missing, generate a
    fresh RSA-2048 key pair and save both files.
    """
    if private_path.is_file() and public_path.is_file():
        print("[INFO] RSA key pair already exists — skipping generation.")
        return

    print("[INFO] Generating new RSA-2048 key pair ...")
    generate_key_pair(private_path, public_path)
    print(f"[OK]   Private key saved to: {private_path}")
    print(f"[OK]   Public  key saved to: {public_path}")


def load_private_key(path: Path = DEFAULT_PRIVATE_KEY_PATH):
    """Load and return an RSA private key object from a PEM file."""
    pem_data = path.read_bytes()
    return serialization.load_pem_private_key(pem_data, password=None)


def load_public_key(path: Path = DEFAULT_PUBLIC_KEY_PATH):
    """Load and return an RSA public key object from a PEM file."""
    pem_data = path.read_bytes()
    return serialization.load_pem_public_key(pem_data)


# ── CLI entry point ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    ensure_keys_exist()

    # Quick verification: load both keys and print their sizes
    priv = load_private_key()
    pub = load_public_key()
    print(f"\n   Private key size : {priv.key_size} bits")
    print(f"   Public  key size : {pub.key_size} bits")
    print("\n   Keys are ready. Copy public_key.pem to your mobile client.")
