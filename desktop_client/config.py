"""
config.py — Loads and validates environment variables for the Desktop Client.

Required env vars (set in .env or system environment):
    FIREBASE_DB_URL        : Firebase Realtime Database URL
    SERVICE_ACCOUNT_PATH   : Path to Firebase Admin SDK service-account JSON
    PRIVATE_KEY_PATH       : Path to the RSA-2048 private key PEM file
    IPC_SHARED_SECRET      : Shared secret authenticating local Windows IPC clients

Optional env vars:
    IPC_PORT               : Localhost TCP port for OS bridge (default: 55555)
"""

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

# ── Load .env from the same directory as this script ────────────────────────
_ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(_ENV_FILE)


# ── Helper ──────────────────────────────────────────────────────────────────
def _require_env(var_name: str) -> str:
    """Return the value of an environment variable or exit with a clear error."""
    value = os.getenv(var_name)
    if not value:
        print(f"[ERROR] Missing required environment variable: {var_name}")
        print(f"        → Copy .env.example to .env and fill in your values.")
        sys.exit(1)
    return value


def _require_file(path_str: str, label: str) -> Path:
    """Resolve a path (relative to desktop_client/) and verify the file exists."""
    path = Path(path_str)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent / path
    if not path.is_file():
        print(f"[ERROR] {label} not found at: {path}")
        sys.exit(1)
    return path


def _require_port(var_name: str, default: int) -> int:
    """Parse and validate a TCP port number from an environment variable."""
    raw = os.getenv(var_name, str(default)).strip()
    try:
        port = int(raw)
    except ValueError:
        print(f"[ERROR] {var_name} must be an integer port, got: {raw!r}")
        sys.exit(1)
    if not (1 <= port <= 65535):
        print(f"[ERROR] {var_name} must be between 1 and 65535, got: {port}")
        sys.exit(1)
    return port


# ── Public configuration values ─────────────────────────────────────────────
FIREBASE_DB_URL: str = _require_env("FIREBASE_DB_URL")
SERVICE_ACCOUNT_PATH: Path = _require_file(
    _require_env("SERVICE_ACCOUNT_PATH"), "Firebase service-account key"
)
PRIVATE_KEY_PATH: Path = _require_file(
    _require_env("PRIVATE_KEY_PATH"), "RSA private key"
)
IPC_HOST: str = "127.0.0.1"
IPC_PORT: int = _require_port("IPC_PORT", 55555)
IPC_SHARED_SECRET: str = _require_env("IPC_SHARED_SECRET")


# ── Quick sanity check when run directly ─────────────────────────────────────
if __name__ == "__main__":
    print(f"   FIREBASE_DB_URL        : {FIREBASE_DB_URL}")
    print(f"   SERVICE_ACCOUNT_PATH   : {SERVICE_ACCOUNT_PATH}")
    print(f"   PRIVATE_KEY_PATH       : {PRIVATE_KEY_PATH}")
    print(f"   IPC_HOST               : {IPC_HOST}")
    print(f"   IPC_PORT               : {IPC_PORT}")
    print(f"   IPC_SHARED_SECRET      : {'*' * 8} (loaded)")
