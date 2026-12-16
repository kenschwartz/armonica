"""Real-server gate: R5 connection-close test via raw sockets.

A uvicorn.Server on a free loopback port with limit_concurrency=5 and
wrap_app(stub, ...) around a stub app. Four connections each send a
complete POST /mcp with no X-Forwarded-For (draws 403) and then one stray
byte every three seconds; a fifth GET /healthz must answer 200 within 30 s.

Without R5 this FAILS at the fifth connection's /healthz check (503), not
earlier: the four refused connections stay open, and the limit of 5 is
high enough that all four 403s are still answered.

The file imports cleanly today because wrap_app is loaded through a loader
that converts ImportError / AttributeError into AssertionError.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
import time
import unittest


def _load_wrap_app():
    try:
        from armonica.server import wrap_app
    except (ImportError, AttributeError) as exc:
        raise AssertionError(
            "R5 property absent: armonica.server has no wrap_app yet "
            f"({exc})"
        ) from exc
    return wrap_app


class _StubApp:
    async def __call__(self, scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _read_response(sock, timeout=5.0) -> bytes:
    """Read bytes from sock until we have a complete HTTP/1.1 response status line."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        # Read until end of headers
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
    except (socket.timeout, OSError):
        pass
    return buf


class LiveStalledRequestTest(unittest.TestCase):

    server = None
    server_thread = None
    port = None

    def setUp(self):
        try:
            wrap_app = _load_wrap_app()
        except AssertionError:
            raise

        import uvicorn

        stub = _StubApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)

        self.port = _free_port()

        # Strip IP-related env vars so there is no ALLOW_LOCAL or IP_ALLOWLIST
        clean_env = {k: v for k, v in os.environ.items()
                     if not k.startswith(("IP_", "ALLOW_LOCAL"))}

        orig_env = os.environ.copy()

        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=self.port,
            limit_concurrency=5,
            log_level="warning",
        )
        self.server = uvicorn.Server(config)

        def run_server():
            # Apply clean env inside the thread for middleware reads
            os.environ.clear()
            os.environ.update(clean_env)
            asyncio.run(self.server.serve())

        self.server_thread = threading.Thread(target=run_server, daemon=True)
        self.server_thread.start()

        # Wait for the server to be ready
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), timeout=0.5)
                s.close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            self.server.should_exit = True
            self.server_thread.join(timeout=5)
            self.fail("live server did not start within 10 seconds")

        self._orig_env = orig_env

    def tearDown(self):
        if self.server is not None:
            self.server.should_exit = True
        if self.server_thread is not None:
            self.server_thread.join(timeout=10)
        # Restore env
        os.environ.clear()
        os.environ.update(self._orig_env)

    def test_refused_connections_closed_so_fifth_healthz_200(self):
        """R5: four refused connections must be closed by the server so that
        limit_concurrency=5 leaves room for the fifth connection's /healthz.

        Why the limit is 5: uvicorn counts the asking connection itself. Without
        R5 the four refused connections stay open (keep-alive), so with the
        fifth connection asking the count is five, which reaches the limit, and
        /healthz gets 503. With R5 the server closes each refused connection,
        the count is one (the asking connection), and /healthz gets 200. A limit
        of 4 would be wrong here: without R5 the fourth 403 would already be a
        503, and the test would fail before it reached its /healthz check.
        """
        port = self.port
        # Build a complete POST /mcp request with no X-Forwarded-For (draws 403)
        req = (
            b"POST /mcp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n"
            b"\r\n"
            b"{}"
        )

        stalling_socks = []
        stop_drip = threading.Event()
        try:
            # Open four connections, each sends the complete request and reads the response
            for _ in range(4):
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                s.sendall(req)
                resp = _read_response(s, timeout=5.0)
                stalling_socks.append(s)
                # Must be a 403 (IP check: no XFF => forbidden)
                self.assertIn(b"403", resp[:20], f"expected 403, got: {resp[:60]!r}")

            # Keep the stalling sockets alive: send one stray byte every 3 seconds
            # for at least 6 seconds so a server without R5 (keeps the sockets open)
            # is detected. We do this in a background thread.

            def drip():
                for _ in range(4):  # ~12 seconds of drip
                    if stop_drip.wait(timeout=3.0):
                        return
                    for s in list(stalling_socks):
                        try:
                            s.sendall(b"X")
                        except OSError:
                            # Server closed the socket (R5 in effect) -- good
                            stalling_socks.remove(s)

            drip_thread = threading.Thread(target=drip, daemon=True)
            drip_thread.start()

            # Fifth connection: GET /healthz -- must answer 200 within 30 seconds
            healthz_req = (
                b"GET /healthz HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"\r\n"
            )
            healthz_status = None
            last_seen = None
            deadline = time.time() + 30.0
            while time.time() < deadline:
                try:
                    hs = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                    hs.sendall(healthz_req)
                    resp5 = _read_response(hs, timeout=5.0)
                    hs.close()
                    last_seen = resp5[:30]
                    if b"200" in resp5[:20]:
                        healthz_status = 200
                        break
                    elif b"503" in resp5[:20]:
                        # All slots occupied -- R5 not yet in effect or server not ready
                        time.sleep(0.5)
                    else:
                        time.sleep(0.2)
                except OSError:
                    time.sleep(0.5)

            stop_drip.set()
            drip_thread.join(timeout=5)

            self.assertEqual(200, healthz_status,
                             "fifth /healthz must answer 200 within 30 s; "
                             "without R5 the four refused connections stay open, "
                             "uvicorn counts them plus the asking connection (five), "
                             f"and /healthz gets 503 forever; last answer {last_seen!r}")

        finally:
            stop_drip.set()
            for s in stalling_socks:
                try:
                    s.close()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
