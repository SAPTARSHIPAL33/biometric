"""
mock_lock_screen.py — Sub-Step 4.2: Simulates the Windows sign-in / 'Enter PIN' screen.

Connects to LocalIPCServer on 127.0.0.1:<IPC_PORT>, sends:
    {"event": "SIGN_IN_ACTIVE", "token": "<IPC_SHARED_SECRET>"}
and waits for:
    {"event": "UNLOCK_AUTHORIZED"}
"""

import json
import socket

from config import IPC_HOST, IPC_PORT, IPC_SHARED_SECRET


def run_mock_lock_screen() -> None:
    print(f"[MOCK LOCK SCREEN] Connecting to {IPC_HOST}:{IPC_PORT}...")
    with socket.create_connection((IPC_HOST, IPC_PORT), timeout=5) as sock:
        sock.settimeout(1.0)
        message = json.dumps({"event": "SIGN_IN_ACTIVE", "token": IPC_SHARED_SECRET}) + "\n"
        sock.sendall(message.encode("utf-8"))
        print("[MOCK LOCK SCREEN] Sent SIGN_IN_ACTIVE — waiting for UNLOCK_AUTHORIZED (Ctrl+C to cancel)...")

        buffer = ""
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue

            if not chunk:
                print("[MOCK LOCK SCREEN] Server closed connection.")
                break

            buffer += chunk.decode("utf-8", errors="replace")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    print(f"[MOCK LOCK SCREEN] Ignored malformed message: {line!r}")
                    continue

                if payload.get("event") == "UNLOCK_AUTHORIZED":
                    print("[MOCK LOCK SCREEN] UNLOCK_AUTHORIZED received! 🔓")
                    return
                print(f"[MOCK LOCK SCREEN] Received event: {payload}")


if __name__ == "__main__":
    try:
        run_mock_lock_screen()
    except ConnectionRefusedError:
        print(
            f"[ERROR] Could not connect to {IPC_HOST}:{IPC_PORT}. "
            "Start firebase_listener.py in Terminal 1 first."
        )
    except KeyboardInterrupt:
        print("\n[MOCK LOCK SCREEN] Cancelled.")
