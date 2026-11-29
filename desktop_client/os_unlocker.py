"""
os_unlocker.py — Sub-Step 4.1: Bidirectional local TCP loopback IPC server.

Listens strictly on 127.0.0.1:<IPC_PORT> for newline-delimited JSON messages
from the Windows lock-screen bridge (e.g., Credential Provider / SYSTEM helper)
and lets the desktop client push UNLOCK_AUTHORIZED commands back to it.

Protocol (newline-delimited JSON):
  Incoming (Windows -> Python):
      {"event": "SIGN_IN_ACTIVE", "token": "<IPC_SHARED_SECRET>"}\n
      -> Authenticates token, enforces a 15s cooldown, invokes callback.

  Outgoing (Python -> Windows):
      {"event": "UNLOCK_AUTHORIZED"}\n
"""

import hmac
import json
import socket
import threading
import time
from typing import Callable, Optional

from config import IPC_HOST, IPC_PORT, IPC_SHARED_SECRET


class LocalIPCServer:
    """Lightweight localhost TCP server for bidirectional Windows IPC."""

    def __init__(
        self,
        host: str = IPC_HOST,
        port: int = IPC_PORT,
        shared_secret: str = IPC_SHARED_SECRET,
        on_sign_in_active: Optional[Callable[[], None]] = None,
        cooldown_seconds: float = 15.0,
    ) -> None:
        self.host = host
        self.port = port
        self.shared_secret = shared_secret
        self.on_sign_in_active = on_sign_in_active
        self.cooldown_seconds = cooldown_seconds

        self._server_sock: Optional[socket.socket] = None
        self._client_sock: Optional[socket.socket] = None
        self._client_lock = threading.Lock()
        self._cooldown_lock = threading.Lock()
        self._last_trigger_at: float = -cooldown_seconds
        self._running = False
        self._accept_thread: Optional[threading.Thread] = None

    @property
    def bound_port(self) -> Optional[int]:
        """Return the actual bound TCP port (useful when started with port=0)."""
        if self._server_sock is None:
            return None
        return self._server_sock.getsockname()[1]

    def start(self) -> None:
        """Bind to 127.0.0.1 and start accepting connections in the background."""
        if self._running:
            return

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(4)
        srv.settimeout(0.5)

        self._server_sock = srv
        self._running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        print(f"[IPC] Listening on {self.host}:{self.bound_port}", flush=True)

    def stop(self) -> None:
        """Stop the IPC server and close any open sockets."""
        self._running = False

        with self._client_lock:
            if self._client_sock is not None:
                try:
                    self._client_sock.close()
                except OSError:
                    pass
                self._client_sock = None

        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None

        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.5)
        print("[IPC] Server stopped.", flush=True)

    def send_unlock_command(self) -> bool:
        """
        Send {"event": "UNLOCK_AUTHORIZED"} to the connected lock-screen client.

        Returns:
            True if the command was written to an active client socket, False otherwise.
        """
        payload = (json.dumps({"event": "UNLOCK_AUTHORIZED"}) + "\n").encode("utf-8")
        with self._client_lock:
            if self._client_sock is None:
                print("[IPC WARN] No lock-screen client connected; cannot send UNLOCK_AUTHORIZED.", flush=True)
                return False
            try:
                self._client_sock.sendall(payload)
                print("[IPC OK]   Sent UNLOCK_AUTHORIZED to lock-screen client.", flush=True)
                return True
            except OSError as exc:
                print(f"[IPC ERROR] Failed sending UNLOCK_AUTHORIZED: {exc}", flush=True)
                try:
                    self._client_sock.close()
                except OSError:
                    pass
                self._client_sock = None
                return False

    def _accept_loop(self) -> None:
        while self._running and self._server_sock is not None:
            try:
                conn, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            print(f"[IPC] Client connected from {addr[0]}:{addr[1]}", flush=True)
            with self._client_lock:
                if self._client_sock is not None:
                    try:
                        self._client_sock.close()
                    except OSError:
                        pass
                self._client_sock = conn

            threading.Thread(
                target=self._handle_client,
                args=(conn,),
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket) -> None:
        buffer = ""
        try:
            conn.settimeout(1.0)
            while self._running:
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    break

                buffer += chunk.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if line:
                        self._process_message(line)
        except OSError:
            pass
        finally:
            with self._client_lock:
                if self._client_sock is conn:
                    self._client_sock = None
            try:
                conn.close()
            except OSError:
                pass
            print("[IPC] Client disconnected.", flush=True)

    def _is_token_valid(self, provided_token: object) -> bool:
        if not isinstance(provided_token, str) or not self.shared_secret:
            return False
        return hmac.compare_digest(provided_token, self.shared_secret)

    def _process_message(self, raw_line: str) -> None:
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError:
            print("[IPC REJECTED] Malformed JSON received.", flush=True)
            return

        if not isinstance(msg, dict):
            print("[IPC REJECTED] JSON payload must be an object.", flush=True)
            return

        if not self._is_token_valid(msg.get("token")):
            print("[IPC REJECTED] Invalid or missing shared secret token.", flush=True)
            return

        event = msg.get("event")
        if event == "SIGN_IN_ACTIVE":
            self._handle_sign_in_active()
        else:
            print(f"[IPC WARN] Unknown event ignored: {event!r}", flush=True)

    def _handle_sign_in_active(self) -> None:
        now = time.monotonic()
        with self._cooldown_lock:
            elapsed = now - self._last_trigger_at
            if elapsed < self.cooldown_seconds:
                remaining = self.cooldown_seconds - elapsed
                print(
                    f"[IPC DEBOUNCED] SIGN_IN_ACTIVE ignored ({remaining:.1f}s cooldown remaining).",
                    flush=True,
                )
                return
            self._last_trigger_at = now

        print("[IPC EVENT] SIGN_IN_ACTIVE verified — triggering callback.", flush=True)
        if self.on_sign_in_active is not None:
            threading.Thread(target=self.on_sign_in_active, daemon=True).start()


# ── Standalone self-test ─────────────────────────────────────────────────────
if __name__ == "__main__":
    triggered_count = 0
    trigger_event = threading.Event()

    def _mock_callback() -> None:
        global triggered_count
        triggered_count += 1
        print(f"   [CALLBACK] Push trigger fired! (count={triggered_count})")
        trigger_event.set()

    server = LocalIPCServer(port=0, on_sign_in_active=_mock_callback, cooldown_seconds=15.0)
    server.start()

    try:
        with socket.create_connection(("127.0.0.1", server.bound_port), timeout=3) as client:
            # 1. Invalid token should be rejected
            client.sendall((json.dumps({"event": "SIGN_IN_ACTIVE", "token": "wrong"}) + "\n").encode())
            time.sleep(0.15)
            assert triggered_count == 0, "Invalid token should not trigger callback!"

            # 2. Valid SIGN_IN_ACTIVE should fire callback
            client.sendall((json.dumps({"event": "SIGN_IN_ACTIVE", "token": IPC_SHARED_SECRET}) + "\n").encode())
            assert trigger_event.wait(timeout=2.0), "Callback did not fire!"
            assert triggered_count == 1

            # 3. Immediate duplicate within 15s should be debounced
            client.sendall((json.dumps({"event": "SIGN_IN_ACTIVE", "token": IPC_SHARED_SECRET}) + "\n").encode())
            time.sleep(0.2)
            assert triggered_count == 1, f"Expected debounce, got count={triggered_count}"

            # 4. Outgoing UNLOCK_AUTHORIZED should be received by client
            sent = server.send_unlock_command()
            assert sent is True, "send_unlock_command() failed!"
            reply = client.makefile("r", encoding="utf-8").readline().strip()
            assert json.loads(reply) == {"event": "UNLOCK_AUTHORIZED"}, f"Unexpected reply: {reply}"

        print("\n[PASS] LocalIPCServer bidirectional IPC + auth + 15s debounce verified.")
    finally:
        server.stop()
