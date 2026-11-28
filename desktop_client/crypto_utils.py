"""
crypto_utils.py — RSA-2048 key-pair management, encryption, and decryption.

Sub-Step 2.3: Adds RSA-OAEP (SHA-256) encrypt / decrypt on top of the
key-generation utilities written in Sub-Step 2.2.
"""

import base64
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


# ── Default key paths (relative to this file's directory) ───────────────────
_BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PRIVATE_KEY_PATH = _BASE_DIR / "private_key.pem"
DEFAULT_PUBLIC_KEY_PATH  = _BASE_DIR / "public_key.pem"


# ── Key generation ───────────────────────────────────────────────────────────
def generate_key_pair(
    private_path: Path = DEFAULT_PRIVATE_KEY_PATH,
    public_path: Path  = DEFAULT_PUBLIC_KEY_PATH,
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
    public_path: Path  = DEFAULT_PUBLIC_KEY_PATH,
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


# ── Key loading ──────────────────────────────────────────────────────────────
def load_private_key(path: Path = DEFAULT_PRIVATE_KEY_PATH):
    """Load and return an RSA private key object from a PEM file."""
    pem_data = path.read_bytes()
    return serialization.load_pem_private_key(pem_data, password=None)


def load_public_key(path: Path = DEFAULT_PUBLIC_KEY_PATH):
    """Load and return an RSA public key object from a PEM file."""
    pem_data = path.read_bytes()
    return serialization.load_pem_public_key(pem_data)


# ── OAEP padding helper ──────────────────────────────────────────────────────
def _oaep() -> padding.OAEP:
    """Return the OAEP padding instance used by both encrypt and decrypt."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# ── Encryption (public key) ──────────────────────────────────────────────────
def encrypt_payload(
    data_dict: dict,
    public_path: Path = DEFAULT_PUBLIC_KEY_PATH,
) -> str:
    """
    Encrypt a Python dictionary with the RSA public key (OAEP / SHA-256).

    Returns a Base64-encoded ciphertext string suitable for storing in
    Firebase or sending over the wire.

    Args:
        data_dict:   The plain-text data to encrypt (must be JSON-serialisable).
        public_path: Path to the PEM file containing the RSA public key.

    Returns:
        Base64-encoded ciphertext string.
    """
    plaintext = json.dumps(data_dict).encode("utf-8")
    pub = load_public_key(public_path)
    ciphertext = pub.encrypt(plaintext, _oaep())
    return base64.b64encode(ciphertext).decode("ascii")


# ── Decryption (private key) ─────────────────────────────────────────────────
def decrypt_payload(
    base64_encrypted_str: str,
    private_path: Path = DEFAULT_PRIVATE_KEY_PATH,
) -> dict:
    """
    Decrypt a Base64-encoded RSA-OAEP ciphertext and return a parsed dict.

    Args:
        base64_encrypted_str: Base64 string produced by ``encrypt_payload``
                              (or by the mobile client).
        private_path:         Path to the PEM file containing the RSA private key.

    Returns:
        Parsed Python dictionary decoded from the decrypted JSON bytes.

    Raises:
        ValueError: If the decrypted bytes are not valid JSON.
        cryptography.exceptions.InvalidKey / ValueError: On bad ciphertext.
    """
    ciphertext = base64.b64decode(base64_encrypted_str)
    priv = load_private_key(private_path)
    plaintext = priv.decrypt(ciphertext, _oaep())
    try:
        return json.loads(plaintext.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Decrypted bytes are not valid JSON: {exc}") from exc


# ── Replay-attack & payload validation ───────────────────────────────────────
class PayloadValidator:
    """
    Validates decrypted unlock payloads against command, freshness, and nonce replay.
    """

    def __init__(
        self,
        max_age_seconds: int = 5,
        expected_command: str = "unlock_pc",
    ) -> None:
        self.max_age_seconds = max_age_seconds
        self.expected_command = expected_command
        # Maps nonce -> unix timestamp when it was first accepted
        self._seen_nonces: dict[str, float] = {}

    def _cleanup_expired_nonces(self, now: float) -> None:
        """Remove nonces older than the expiration window."""
        expired = [
            nonce
            for nonce, seen_at in self._seen_nonces.items()
            if (now - seen_at) > self.max_age_seconds
        ]
        for nonce in expired:
            del self._seen_nonces[nonce]

    def validate(self, payload: dict, current_time: float | None = None) -> dict:
        """
        Validate a decrypted payload dictionary.

        Raises:
            ValueError: If command, timestamp, or nonce is invalid, expired, or replayed.
        """
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object.")

        command = payload.get("command")
        if command != self.expected_command:
            raise ValueError(
                f"Invalid command: expected {self.expected_command!r}, got {command!r}."
            )

        timestamp = payload.get("timestamp")
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
            raise ValueError("Missing or invalid 'timestamp' field.")

        now = time.time() if current_time is None else current_time
        if abs(now - timestamp) > self.max_age_seconds:
            raise ValueError(
                f"Payload expired: age {abs(now - timestamp):.2f}s exceeds {self.max_age_seconds}s window."
            )

        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not nonce.strip():
            raise ValueError("Missing or invalid 'nonce' field.")

        self._cleanup_expired_nonces(now)

        if nonce in self._seen_nonces:
            raise ValueError(f"Replay detected: nonce {nonce!r} has already been used.")

        self._seen_nonces[nonce] = now
        return payload


# ── CLI entry point (round-trip smoke test) ──────────────────────────────────
if __name__ == "__main__":
    ensure_keys_exist()

    priv = load_private_key()
    pub  = load_public_key()
    print(f"\n   Private key size : {priv.key_size} bits")
    print(f"   Public  key size : {pub.key_size} bits")
    print("\n   Keys are ready. Copy public_key.pem to your mobile client.")

    # ── RSA-OAEP round-trip smoke test ──────────────────────────────────────
    print("\n── RSA-OAEP round-trip test ─────────────────────────────────────")
    sample = {
        "action": "unlock",
        "user": "demo",
        "timestamp": 1700000000,
    }
    print(f"   Original  : {sample}")

    token = encrypt_payload(sample)
    print(f"   Encrypted : {token[:60]}...")   # show first 60 chars

    recovered = decrypt_payload(token)
    print(f"   Decrypted : {recovered}")

    assert recovered == sample, "Round-trip FAILED — data mismatch!"
    print("\n   [PASS] Encrypt → Decrypt round-trip verified successfully.")
