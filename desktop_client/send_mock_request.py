"""
send_mock_request.py — Sub-Step 2.7: Cloud simulator for mobile unlock requests.

Builds a valid unlock payload (command, current timestamp, random UUID nonce),
encrypts it with public_key.pem via crypto_utils.encrypt_payload(), and pushes
it to /unlock_requests in Firebase Realtime Database.
"""

import time
import uuid

import firebase_admin
from firebase_admin import credentials, db

from config import FIREBASE_DB_URL, SERVICE_ACCOUNT_PATH
from crypto_utils import DEFAULT_PUBLIC_KEY_PATH, encrypt_payload


def _init_firebase() -> None:
    """Initialise Firebase Admin SDK if not already initialised."""
    if not firebase_admin._apps:
        cred = credentials.Certificate(str(SERVICE_ACCOUNT_PATH))
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})


def send_mock_unlock_request() -> None:
    """Create, encrypt, and push a simulated unlock request to Firebase."""
    _init_firebase()

    payload = {
        "command": "unlock_pc",
        "timestamp": int(time.time()),
        "nonce": str(uuid.uuid4()),
    }
    print(f"[INFO] Plain payload : {payload}")

    encrypted_token = encrypt_payload(payload, public_path=DEFAULT_PUBLIC_KEY_PATH)
    print(f"[INFO] Encrypted     : {encrypted_token[:60]}...")

    ref = db.reference("/unlock_requests")
    ref.set({"payload": encrypted_token})
    print("[OK]   Pushed encrypted payload to /unlock_requests in Firebase.")


if __name__ == "__main__":
    send_mock_unlock_request()
