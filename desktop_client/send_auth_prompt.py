"""
send_auth_prompt.py — Sub-Step 3.7: PC-side push notification trigger.

Reads the phone's push token from Firebase Realtime Database at
/devices/my_phone/push_token and sends a high-priority push notification
to the phone's 'unlock-alerts' Android channel with a current timestamp.

Supports:
  - Native FCM device tokens (via firebase_admin.messaging)
  - Expo push tokens (ExponentPushToken[...]) via the Expo Push HTTP API
"""

import json
import time
import urllib.request

import firebase_admin
from firebase_admin import credentials, db, messaging

from config import FIREBASE_DB_URL, SERVICE_ACCOUNT_PATH


def _init_firebase() -> None:
    """Initialise Firebase Admin SDK if not already initialised."""
    if not firebase_admin._apps:
        cred = credentials.Certificate(str(SERVICE_ACCOUNT_PATH))
        firebase_admin.initialize_app(cred, {"databaseURL": FIREBASE_DB_URL})


def _send_via_expo_push(expo_token: str, timestamp_str: str) -> str:
    """
    Send a push via the Expo Push HTTP API when an ExponentPushToken is stored.
    Used as fallback when running in Expo Go / without a native FCM token.
    """
    payload = json.dumps(
        {
            "to": expo_token,
            "title": "Laptop Sign-In Detected",
            "body": "Tap to verify fingerprint",
            "priority": "high",
            "channelId": "unlock-alerts",
            "sound": "default",
            "data": {
                "type": "unlock_prompt",
                "timestamp": timestamp_str,
            },
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        "https://exp.host/--/api/v2/push/send",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8")


def trigger_mobile_biometric_prompt() -> str:
    """
    Fetch the phone's push token from Firebase and send a high-priority
    biometric unlock notification.

    Flow:
        PC calls this → Phone vibrates with popup → User taps popup
        → Fingerprint scan → encrypt payload → push to /unlock_requests
        → firebase_listener.py decrypts and verifies → [AUTHORIZED]

    Returns:
        FCM message ID or Expo Push API response string.

    Raises:
        RuntimeError: If no push token is registered in Firebase.
    """
    _init_firebase()

    # Read push token saved by the mobile app at startup
    push_token = db.reference("/devices/my_phone/push_token").get()
    if not push_token or not isinstance(push_token, str):
        raise RuntimeError(
            "No push token found at /devices/my_phone/push_token. "
            "Open the mobile app first so it can register the device."
        )

    timestamp_str = str(int(time.time()))
    print(f"[INFO] Push token type : {'Expo' if push_token.startswith('ExponentPushToken') else 'FCM'}")
    print(f"[INFO] Push token      : {push_token[:40]}...")
    print(f"[INFO] Timestamp       : {timestamp_str}")

    # ── Expo Push API (Expo Go / dev builds without direct FCM) ─────────────
    if push_token.startswith("ExponentPushToken["):
        print("[INFO] Sending via Expo Push API ...")
        result = _send_via_expo_push(push_token, timestamp_str)
        print(f"[OK]   Expo push sent: {result}")
        return result

    # ── Native FCM (Expo Dev Build / production) ─────────────────────────────
    print("[INFO] Sending high-priority FCM push via firebase-admin ...")
    message = messaging.Message(
        token=push_token,
        notification=messaging.Notification(
            title="Laptop Sign-In Detected",
            body="Tap to verify fingerprint",
        ),
        data={
            "type": "unlock_prompt",
            "timestamp": timestamp_str,
        },
        android=messaging.AndroidConfig(
            priority="high",
            ttl=30,                    # discard if not delivered within 30s
            notification=messaging.AndroidNotification(
                channel_id="unlock-alerts",
                priority="max",        # heads-up / pop-over on screen
                sound="default",
            ),
        ),
    )
    message_id = messaging.send(message)
    print(f"[OK]   FCM push sent! Message ID: {message_id}")
    return message_id


if __name__ == "__main__":
    trigger_mobile_biometric_prompt()
