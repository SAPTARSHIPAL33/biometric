"""
firebase_listener.py — Sub-Step 2.6: Firebase listener with full crypto integration.

Flow:
  1. Poll /unlock_requests every second.
  2. When data arrives, extract the Base64 ciphertext.
  3. Delete the node immediately (consume-once).
  4. Decrypt with RSA-OAEP private key (decrypt_payload).
  5. Validate command, timestamp freshness, and nonce replay (PayloadValidator).
  6. Log [AUTHORIZED] or [REJECTED] — never crash the loop on bad data.
"""

import time

import firebase_admin
from firebase_admin import credentials, db

from config import FIREBASE_DB_URL, SERVICE_ACCOUNT_PATH
from crypto_utils import PayloadValidator, decrypt_payload

POLL_INTERVAL_SECONDS = 1

# One shared validator instance so its nonce cache persists across events.
_validator = PayloadValidator(max_age_seconds=180, expected_command="unlock_pc")


# ── Firebase initialisation (idempotent) ─────────────────────────────────────
def _init_firebase() -> None:
    if not firebase_admin._apps:
        cred = credentials.Certificate(str(SERVICE_ACCOUNT_PATH))
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})
        print(f"[OK]  Firebase initialised → {FIREBASE_DB_URL}")


# ── Payload processing ────────────────────────────────────────────────────────
def _process(raw_data) -> None:
    """
    Extract, decrypt, and validate the incoming payload.
    Logs [AUTHORIZED] on success, [REJECTED] on any failure.
    Never raises — all exceptions are caught and logged.
    """
    # ── Step 1: Extract the Base64 ciphertext ───────────────────────────────
    if isinstance(raw_data, dict):
        # Mobile client is expected to push: { "payload": "<base64>" }
        b64_cipher = raw_data.get("payload")
    elif isinstance(raw_data, str):
        # Fallback: the whole value is the Base64 string
        b64_cipher = raw_data
    else:
        print(f"[REJECTED] Unknown data format received: {type(raw_data).__name__}", flush=True)
        return

    if not b64_cipher or not isinstance(b64_cipher, str):
        print("[REJECTED] No 'payload' field found or it is empty.", flush=True)
        return

    # ── Step 2: Decrypt ──────────────────────────────────────────────────────
    try:
        decrypted = decrypt_payload(b64_cipher)
    except Exception as exc:
        print(f"[REJECTED] Decryption failed: {exc}", flush=True)
        return

    print(f"   Decrypted payload : {decrypted}", flush=True)

    # ── Step 3: Validate (command, freshness, nonce replay) ─────────────────
    try:
        _validator.validate(decrypted)
    except ValueError as exc:
        print(f"[REJECTED] Validation failed: {exc}", flush=True)
        return

    # ── All checks passed ────────────────────────────────────────────────────
    print("[AUTHORIZED] ✅ Unlock verified! Triggering PC unlock...", flush=True)
    # TODO Sub-Step 3: call the actual OS unlock / lock action here.


# ── Main polling loop ─────────────────────────────────────────────────────────
def start_listening() -> None:
    _init_firebase()
    ref = db.reference("/unlock_requests")
    print(f"[INFO] Polling /unlock_requests every {POLL_INTERVAL_SECONDS}s (Ctrl+C to stop).\n")

    while True:
        try:
            data = ref.get()
            if data is not None:
                print("\n── Incoming data on /unlock_requests ───────────────────────────")
                print(f"   raw data : {data}", flush=True)

                # Delete FIRST so a crash during processing doesn't leave
                # the payload in Firebase and replay it on the next poll.
                ref.delete()
                print("   [OK]  Node cleared from Firebase.", flush=True)

                _process(data)

        except Exception as exc:
            print(f"[ERROR] Poll error: {exc}", flush=True)

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        start_listening()
    except KeyboardInterrupt:
        print("\n[INFO] Listener stopped.")
