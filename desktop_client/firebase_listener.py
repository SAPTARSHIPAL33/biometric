"""
firebase_listener.py — Sub-Step 2.5: Basic Firebase Realtime Database listener.

Uses polling (ref.get every second) instead of ref.listen() SSE, which is
unreliable in firebase-admin Python after the first event.

crypto_utils.py is NOT wired in yet — this step verifies raw connectivity only.
"""

import time

import firebase_admin
from firebase_admin import credentials, db

from config import FIREBASE_DB_URL, SERVICE_ACCOUNT_PATH

POLL_INTERVAL_SECONDS = 1


# ── Firebase initialisation (idempotent) ─────────────────────────────────────
def _init_firebase() -> None:
    if not firebase_admin._apps:
        cred = credentials.Certificate(str(SERVICE_ACCOUNT_PATH))
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})
        print(f"[OK]  Firebase initialised → {FIREBASE_DB_URL}")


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
                print(f"   data : {data}", flush=True)

                # Clear the node immediately so it is consumed exactly once.
                ref.delete()
                print("   [OK]  /unlock_requests cleared from Firebase.", flush=True)

        except Exception as exc:
            print(f"[ERROR] Poll failed: {exc}", flush=True)

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        start_listening()
    except KeyboardInterrupt:
        print("\n[INFO] Listener stopped.")
