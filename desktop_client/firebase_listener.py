"""
firebase_listener.py — Sub-Step 4.2: Integrated Firebase listener + local OS IPC bridge.

Flow:
  1. Start LocalIPCServer (127.0.0.1:<IPC_PORT>).
  2. When Windows lock screen sends SIGN_IN_ACTIVE -> call trigger_mobile_biometric_prompt().
  3. Poll Firebase /unlock_requests every second.
  4. When data arrives, delete node, decrypt RSA-OAEP payload, and validate replay/timestamp.
  5. On [AUTHORIZED], call ipc_server.send_unlock_command() -> sends UNLOCK_AUTHORIZED.
"""

import time

import firebase_admin
from firebase_admin import credentials, db

from config import FIREBASE_DB_URL, SERVICE_ACCOUNT_PATH
from crypto_utils import PayloadValidator, decrypt_payload
from os_unlocker import LocalIPCServer
from send_auth_prompt import trigger_mobile_biometric_prompt

POLL_INTERVAL_SECONDS = 1

# One shared validator instance so its nonce cache persists across events.
_validator = PayloadValidator(max_age_seconds=180, expected_command="unlock_pc")


# ── Firebase initialisation (idempotent) ─────────────────────────────────────
def _init_firebase() -> None:
    if not firebase_admin._apps:
        cred = credentials.Certificate(str(SERVICE_ACCOUNT_PATH))
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})
        print(f"[OK]  Firebase initialised → {FIREBASE_DB_URL}")


# ── IPC callback (Windows -> PC -> Phone) ────────────────────────────────────
def _on_sign_in_active() -> None:
    """Triggered by LocalIPCServer when the Windows sign-in screen appears."""
    try:
        trigger_mobile_biometric_prompt()
    except Exception as exc:
        print(f"[ERROR] Failed to trigger mobile biometric prompt: {exc}", flush=True)


# ── Payload processing (Phone -> Firebase -> PC -> Windows) ──────────────────
def _process(raw_data, ipc_server: LocalIPCServer) -> None:
    """
    Extract, decrypt, and validate the incoming payload.
    On [AUTHORIZED], dispatches UNLOCK_AUTHORIZED via ipc_server.
    Never raises — all exceptions are caught and logged.
    """
    # ── Step 1: Extract the Base64 ciphertext ───────────────────────────────
    if isinstance(raw_data, dict):
        b64_cipher = raw_data.get("payload")
    elif isinstance(raw_data, str):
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

    # ── Step 4: Authorize & notify Windows lock screen ──────────────────────
    print("[AUTHORIZED] ✅ Unlock verified! Sending UNLOCK_AUTHORIZED to OS bridge...", flush=True)
    ipc_server.send_unlock_command()


# ── Main entry point ──────────────────────────────────────────────────────────
def start_listening() -> None:
    _init_firebase()

    ipc_server = LocalIPCServer(on_sign_in_active=_on_sign_in_active)
    ipc_server.start()

    ref = db.reference("/unlock_requests")
    print(f"[INFO] Polling /unlock_requests every {POLL_INTERVAL_SECONDS}s (Ctrl+C to stop).\n")

    try:
        while True:
            try:
                data = ref.get()
                if data is not None:
                    print("\n── Incoming data on /unlock_requests ───────────────────────────")
                    print(f"   raw data : {data}", flush=True)

                    # Delete FIRST so a crash during processing doesn't replay it.
                    ref.delete()
                    print("   [OK]  Node cleared from Firebase.", flush=True)

                    _process(data, ipc_server)

            except Exception as exc:
                print(f"[ERROR] Poll error: {exc}", flush=True)

            time.sleep(POLL_INTERVAL_SECONDS)
    finally:
        ipc_server.stop()


if __name__ == "__main__":
    try:
        start_listening()
    except KeyboardInterrupt:
        print("\n[INFO] Listener stopped.")
