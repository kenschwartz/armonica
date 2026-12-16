"""Gating tests 1-19: stalled-request defences (R1-R5).

Round 2: tests 8, 11, 12 and 19 tightened to match the amended design note.

Tests run against unmodified code (commit 20bdc95) with every test failing
by assertion, never by error. The module imports cleanly today because all
new names are loaded lazily inside loader helpers that convert ImportError /
AttributeError / TypeError into an AssertionError naming the missing piece.

CI: python -m unittest discover tests   (Python 3.11 and 3.13)
     pytest tests/test_gate_stalled_request.py  (also works)
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


# ---------------------------------------------------------------------------
# Lazy loaders
# ---------------------------------------------------------------------------

def _load_wrap_app():
    try:
        from armonica.server import wrap_app
    except (ImportError, AttributeError) as exc:
        raise AssertionError(
            "R1-R4 property absent: armonica.server has no wrap_app yet "
            f"({exc})"
        ) from exc
    return wrap_app


def _load_inflight_cls():
    try:
        from armonica.server import InflightLimitMiddleware
    except (ImportError, AttributeError) as exc:
        raise AssertionError(
            "R3 property absent: armonica.server has no InflightLimitMiddleware "
            f"({exc})"
        ) from exc
    return InflightLimitMiddleware


def _load_body_timeout_helpers():
    missing = []
    for name in ("BODY_READ_TIMEOUT", "_body_read_timeout", "_per_address_inflight", "_max_inflight"):
        try:
            import armonica.server as _s
            getattr(_s, name)
        except AttributeError:
            missing.append(name)
    if missing:
        raise AssertionError(
            f"R2/R3/R4 property absent: armonica.server missing {missing}"
        )
    from armonica.server import (
        BODY_READ_TIMEOUT,
        _body_read_timeout,
        _per_address_inflight,
        _max_inflight,
    )
    return BODY_READ_TIMEOUT, _body_read_timeout, _per_address_inflight, _max_inflight


def _load_cmd_serve():
    try:
        from armonica.__main__ import cmd_serve
    except (ImportError, AttributeError) as exc:
        raise AssertionError(f"cmd_serve unavailable ({exc})") from exc
    return cmd_serve


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

ALLOWED_ADDR = "160.79.104.5"
OUTSIDE_ADDR = "8.8.8.8"


def _make_scope(path, *, xff=None, method="POST", client=("127.0.0.1", 40000)):
    headers = [(b"host", b"vault-test.example")]
    if xff is not None:
        if isinstance(xff, list):
            for entry in xff:
                headers.append((b"x-forwarded-for", entry.encode()))
        else:
            headers.append((b"x-forwarded-for", xff.encode()))
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
        "scheme": "https",
        "server": ("vault-test.example", 443),
        "client": client,
        "root_path": "",
        "http_version": "1.1",
    }


def _make_scope_with_clen(path, clen, *, xff=None, **kw):
    scope = _make_scope(path, xff=xff, **kw)
    scope["headers"].append((b"content-length", str(clen).encode()))
    return scope


class _RecordApp:
    def __init__(self):
        self.calls = 0
        self.bodies = []

    async def __call__(self, scope, receive, send):
        self.calls += 1
        body = b""
        while True:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                break
            body += msg.get("body", b"")
            if not msg.get("more_body", False):
                break
        self.bodies.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _base_env():
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("IP_", "ALLOW_LOCAL"))
    }


def _run_stack(scope, receive_callable, *, max_body=1024, read_timeout=0.3,
               per_address=4, env=None):
    wrap_app = _load_wrap_app()
    stub = _RecordApp()
    app = wrap_app(stub, max_body=max_body, read_timeout=read_timeout, per_address=per_address)
    sent = []

    async def snd(msg):
        sent.append(msg)

    base = _base_env()
    if env:
        base.update(env)

    async def run():
        await asyncio.wait_for(app(scope, receive_callable, snd), timeout=5.0)

    with mock.patch.dict(os.environ, base, clear=True):
        asyncio.run(run())

    start = next((m for m in sent if m["type"] == "http.response.start"), None)
    status = start["status"] if start else None
    hdrs = dict(start.get("headers", [])) if start else {}
    return status, hdrs, stub.calls, stub


# ---------------------------------------------------------------------------
# T1
# ---------------------------------------------------------------------------

class Test01NonAllowedAddressNoReceive(unittest.TestCase):
    """T1: non-allowed IP on /mcp -- 403 and receive never awaited."""

    def test_nonallowed_mcp_no_body_read_control_allowed_does_read(self):
        receive_awaited = []

        def stalling():
            async def receive():
                receive_awaited.append(True)
                return {"type": "http.request", "body": b"", "more_body": False}
            return receive

        scope = _make_scope_with_clen("/mcp", 1000, xff=OUTSIDE_ADDR)
        status, _, app_calls, _ = _run_stack(scope, stalling(), max_body=65536, read_timeout=0.3)
        self.assertEqual(403, status, f"expected 403 for non-allowed address, got {status}")
        self.assertEqual(0, len(receive_awaited),
                         "receive must not be awaited for a non-allowed address on /mcp")

        # Control: allowed address DOES await receive
        receive_awaited2 = []

        def allowed_recv():
            async def receive():
                receive_awaited2.append(True)
                return {"type": "http.request", "body": b"payload", "more_body": False}
            return receive

        scope2 = _make_scope_with_clen("/mcp", 7, xff=ALLOWED_ADDR)
        _run_stack(scope2, allowed_recv(), max_body=65536, read_timeout=0.3)
        self.assertGreater(len(receive_awaited2), 0,
                           "control: an allowed address on /mcp must await receive")


# ---------------------------------------------------------------------------
# T2
# ---------------------------------------------------------------------------

class Test02AllowedAddressStallThenDeadline(unittest.TestCase):
    """T2: allowed IP, /mcp, stalls after first chunk -- 408; app not called."""

    def test_stall_after_first_chunk_gives_408_app_not_called(self):
        def recv_fn():
            sent_first = []
            async def receive():
                if not sent_first:
                    sent_first.append(True)
                    return {"type": "http.request", "body": b"start", "more_body": True}
                await asyncio.sleep(10)
                return {"type": "http.request", "body": b"rest", "more_body": False}
            return receive

        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        status, _, app_calls, _ = _run_stack(scope, recv_fn(), read_timeout=0.25, max_body=65536)
        self.assertEqual(408, status, f"stalled allowed /mcp must 408, got {status}")
        self.assertEqual(0, app_calls, "app must not be called after a 408")

        # Control: body that completes inside deadline reaches app
        def fast_fn():
            done = []
            async def receive():
                if not done:
                    done.append(1)
                    return {"type": "http.request", "body": b"complete body", "more_body": False}
                return {"type": "http.disconnect"}
            return receive

        scope2 = _make_scope("/mcp", xff=ALLOWED_ADDR)
        status2, _, app_calls2, _ = _run_stack(scope2, fast_fn(), read_timeout=0.25, max_body=65536)
        self.assertGreaterEqual(app_calls2, 1,
                                "control: a body that arrives promptly must reach the stub app")


# ---------------------------------------------------------------------------
# T3
# ---------------------------------------------------------------------------

class Test03NeverStartsGives408(unittest.TestCase):
    """T3: body never starts -- 408 from allowed /mcp and from /register."""

    def _stall(self):
        async def receive():
            await asyncio.sleep(10)
            return {"type": "http.request", "body": b"", "more_body": False}
        return receive

    def _instant(self):
        done = []
        async def receive():
            if not done:
                done.append(1)
                return {"type": "http.request", "body": b"payload", "more_body": False}
            return {"type": "http.disconnect"}
        return receive

    def test_allowed_mcp_body_never_starts_408(self):
        scope = _make_scope_with_clen("/mcp", 500, xff=ALLOWED_ADDR)
        status, _, _, _ = _run_stack(scope, self._stall(), read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status, f"expected 408 when body never arrives on /mcp, got {status}")

    def test_register_any_address_body_never_starts_408(self):
        scope = _make_scope_with_clen("/register", 500)
        status, _, _, _ = _run_stack(scope, self._stall(), read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status,
                         f"expected 408 on /register with stalled body, got {status}")

    def test_control_body_at_once_mcp_reaches_app(self):
        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        status, _, app_calls, _ = _run_stack(scope, self._instant(), read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: a body that arrives promptly must reach the stub app")

    def test_control_register_at_once_reaches_app(self):
        scope = _make_scope("/register")
        status, _, app_calls, _ = _run_stack(scope, self._instant(), read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: /register with quick body must reach app")


# ---------------------------------------------------------------------------
# T4
# ---------------------------------------------------------------------------

class Test04DrippingExceedsDeadline(unittest.TestCase):
    """T4: drip shorter than deadline per chunk but total > deadline -- 408."""

    def _drip(self, chunk_delay, num_chunks):
        sent = []
        async def receive():
            if len(sent) < num_chunks:
                await asyncio.sleep(chunk_delay)
                sent.append(1)
                return {"type": "http.request", "body": b"x" * 10,
                        "more_body": len(sent) < num_chunks}
            return {"type": "http.disconnect"}
        return receive

    def _burst(self, num_chunks):
        sent = []
        async def receive():
            if len(sent) < num_chunks:
                sent.append(1)
                return {"type": "http.request", "body": b"x" * 10,
                        "more_body": len(sent) < num_chunks}
            return {"type": "http.disconnect"}
        return receive

    def test_drip_exceeds_deadline_408(self):
        # read_timeout=0.3s; 5 chunks at 0.1s each = 0.5s total > 0.3s
        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        status, _, _, _ = _run_stack(scope, self._drip(0.1, 5), read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status,
                         f"total drip time > deadline must give 408, got {status}")

    def test_control_burst_no_pauses_reaches_app(self):
        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        status, _, app_calls, _ = _run_stack(scope, self._burst(5), read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: burst send without pauses must reach app")


# ---------------------------------------------------------------------------
# T5
# ---------------------------------------------------------------------------

class Test05LoginAuthorizeStalled(unittest.TestCase):
    """T5: /login and /authorize with stalled body -- 408."""

    def _stall(self):
        async def receive():
            await asyncio.sleep(10)
            return {"type": "http.request", "body": b"", "more_body": False}
        return receive

    def _complete(self):
        done = []
        async def receive():
            if not done:
                done.append(1)
                return {"type": "http.request", "body": b"passphrase=x", "more_body": False}
            return {"type": "http.disconnect"}
        return receive

    def test_login_stall_408(self):
        scope = _make_scope("/login")
        status, _, _, _ = _run_stack(scope, self._stall(), read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status, f"stalled /login must 408, got {status}")

    def test_authorize_stall_408(self):
        scope = _make_scope("/authorize")
        status, _, _, _ = _run_stack(scope, self._stall(), read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status, f"stalled /authorize must 408, got {status}")

    def test_login_complete_reaches_app(self):
        scope = _make_scope("/login")
        _, _, app_calls, _ = _run_stack(scope, self._complete(), read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: complete /login body must reach app")

    def test_authorize_complete_reaches_app(self):
        scope = _make_scope("/authorize")
        _, _, app_calls, _ = _run_stack(scope, self._complete(), read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: complete /authorize body must reach app")


# ---------------------------------------------------------------------------
# T6
# ---------------------------------------------------------------------------

class Test06LargeBodyInChunksReachesApp(unittest.TestCase):
    """T6: 200,000-byte body as 40,000 five-byte chunks reaches app intact."""

    def _chunk_recv(self, total, chunk_size=5):
        data = b"x" * total
        chunks = [data[i:i + chunk_size] for i in range(0, total, chunk_size)]
        idx = [0]
        async def receive():
            if idx[0] < len(chunks):
                c = chunks[idx[0]]
                idx[0] += 1
                return {"type": "http.request", "body": c,
                        "more_body": idx[0] < len(chunks)}
            return {"type": "http.disconnect"}
        return receive

    def test_200000_bytes_reaches_app_intact(self):
        scope = _make_scope("/login")
        status, _, app_calls, stub = _run_stack(
            scope, self._chunk_recv(200_000),
            max_body=200_001, read_timeout=5.0
        )
        self.assertGreaterEqual(app_calls, 1, "200,000-byte body must reach app")
        self.assertEqual(200_000, len(stub.bodies[0]),
                         "body must arrive byte for byte")

    def test_200001_bytes_gets_413(self):
        scope = _make_scope("/login")
        status, _, _, _ = _run_stack(
            scope, self._chunk_recv(200_001),
            max_body=200_000, read_timeout=5.0
        )
        self.assertEqual(413, status, f"one byte over cap must 413, got {status}")


# ---------------------------------------------------------------------------
# Concurrency helper
# ---------------------------------------------------------------------------

def _hold_n_then_extra(path, held_xffs, extra_xff, *,
                       per_address=4, read_timeout=5.0,
                       client=("127.0.0.1", 40000),
                       extra_client=("127.0.0.1", 40001),
                       env_extra=None):
    """Hold len(held_xffs) requests, fire one more with extra_xff.
    Returns the status of the extra request."""
    wrap_app = _load_wrap_app()
    stub = _RecordApp()
    app = wrap_app(stub, max_body=65536, read_timeout=read_timeout, per_address=per_address)
    gate = asyncio.Event()
    result = {}

    async def run():
        async def held(xff):
            sc = _make_scope(path, xff=xff, client=client)
            sl = []
            async def snd(m): sl.append(m)
            async def rcv():
                await gate.wait()
                return {"type": "http.request", "body": b"x", "more_body": False}
            await app(sc, rcv, snd)

        tasks = [asyncio.create_task(held(xff)) for xff in held_xffs]
        await asyncio.sleep(0.05)

        sc5 = _make_scope(path, xff=extra_xff, client=extra_client)
        s5 = []
        async def snd5(m): s5.append(m)
        async def rcv5():
            return {"type": "http.request", "body": b"x", "more_body": False}
        await asyncio.wait_for(app(sc5, rcv5, snd5), timeout=3.0)
        st5 = next((m for m in s5 if m["type"] == "http.response.start"), None)
        result["status"] = st5["status"] if st5 else None

        gate.set()
        await asyncio.gather(*tasks)

    base = _base_env()
    if env_extra:
        base.update(env_extra)
    with mock.patch.dict(os.environ, base, clear=True):
        asyncio.run(asyncio.wait_for(run(), timeout=15.0))
    return result.get("status")


# ---------------------------------------------------------------------------
# T7
# ---------------------------------------------------------------------------

class Test07FifthFromOneAddressGets429(unittest.TestCase):
    """T7: fifth request from one address while four held -- 429 on each path."""

    def _test_path(self, path):
        status = _hold_n_then_extra(
            path,
            [OUTSIDE_ADDR] * 4,
            OUTSIDE_ADDR,
        )
        self.assertEqual(429, status,
                         f"{path}: fifth from same address must 429, got {status}")

    def test_fifth_held_login_gets_429(self):
        self._test_path("/login")

    def test_fifth_held_authorize_gets_429(self):
        self._test_path("/authorize")

    def test_fifth_held_register_gets_429(self):
        self._test_path("/register")

    def test_fifth_held_madeup_path_gets_429(self):
        self._test_path("/xyzzy")

    def test_fifth_different_address_admitted(self):
        status = _hold_n_then_extra(
            "/login",
            [OUTSIDE_ADDR] * 4,
            "1.2.3.5",
        )
        self.assertNotEqual(429, status,
                            "control: fifth from a different address must not get 429")


# ---------------------------------------------------------------------------
# T8
# ---------------------------------------------------------------------------

class Test08BucketRules(unittest.TestCase):
    """T8: bucket derivation rules."""

    def test_different_entries_but_same_last_share_bucket(self):
        status = _hold_n_then_extra(
            "/login",
            ["1.1.1.1, 5.5.5.5"] * 4,
            "2.2.2.2, 5.5.5.5",
        )
        self.assertEqual(429, status,
                         "five requests with same last-entry must share a bucket (429)")

    def test_different_last_entries_different_buckets(self):
        status = _hold_n_then_extra(
            "/login",
            ["1.1.1.1, 5.5.5.5"] * 4,
            "1.1.1.1, 6.6.6.6",
        )
        self.assertNotEqual(429, status,
                            "control: different last entries must use different buckets")

    def test_two_ipv6_in_same_64_share_bucket(self):
        status = _hold_n_then_extra(
            "/login",
            ["2001:db8::1"] * 4,
            "2001:db8::2",
        )
        self.assertEqual(429, status,
                         "two IPv6 addresses in the same /64 must share a bucket")

    def test_ipv4_mapped_shares_bucket_with_plain_ipv4(self):
        status = _hold_n_then_extra(
            "/login",
            ["::ffff:1.2.3.4"] * 4,
            "1.2.3.4",
        )
        self.assertEqual(429, status,
                         "::ffff:1.2.3.4 and 1.2.3.4 must share a bucket")

    def test_two_different_ipv4_mapped_do_not_share_bucket(self):
        status = _hold_n_then_extra(
            "/login",
            ["::ffff:1.2.3.4"] * 4,
            "::ffff:5.6.7.8",
        )
        self.assertNotEqual(429, status,
                            "control: two different IPv4-mapped addresses must not share a bucket")

    def _run_single(self, xff_value, client=("7.7.7.7", 9999)):
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)
        scope = _make_scope("/login", xff=xff_value, client=client)
        sent = []
        async def snd(m): sent.append(m)
        async def rcv():
            return {"type": "http.request", "body": b"x", "more_body": False}
        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(app(scope, rcv, snd), timeout=3.0))
        return next((m for m in sent if m["type"] == "http.response.start"), None)

    def _hold_mixed_then_extra(self, held, extra, *, path="/login",
                               client=("7.7.7.7", 9000)):
        """Hold requests (list of xff values, None = no header) from ONE socket
        peer, then fire one more. Returns the extra request's status."""
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)
        gate = asyncio.Event()
        result = {}

        async def run():
            async def held_one(xff):
                sc = _make_scope(path, xff=xff, client=client)
                sl = []
                async def snd(m): sl.append(m)
                async def rcv():
                    await gate.wait()
                    return {"type": "http.request", "body": b"x", "more_body": False}
                await app(sc, rcv, snd)

            tasks = [asyncio.create_task(held_one(x)) for x in held]
            await asyncio.sleep(0.05)
            sc5 = _make_scope(path, xff=extra, client=client)
            s5 = []
            async def snd5(m): s5.append(m)
            async def rcv5():
                return {"type": "http.request", "body": b"x", "more_body": False}
            await asyncio.wait_for(app(sc5, rcv5, snd5), timeout=3.0)
            st5 = next((m for m in s5 if m["type"] == "http.response.start"), None)
            result["status"] = st5["status"] if st5 else None
            gate.set()
            await asyncio.gather(*tasks)

        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(run(), timeout=15.0))
        return result.get("status")

    def test_empty_last_entry_shares_socket_peer_bucket(self):
        # Three held with no header plus one held with an empty last entry,
        # all from the same socket peer, make four in one bucket: the fifth
        # (no header) must get 429.
        status = self._hold_mixed_then_extra(
            [None, None, None, "1.2.3.4, "], None)
        self.assertEqual(429, status,
                         "an empty last X-Forwarded-For entry must share the socket "
                         f"peer's bucket with header-less requests; fifth got {status}")

    def test_empty_last_entry_extra_joins_peer_bucket(self):
        # Four held with no header (peer bucket full); the fifth carries an
        # empty last entry and must land in that same bucket.
        status = self._hold_mixed_then_extra(
            [None] * 4, "1.2.3.4, ")
        self.assertEqual(429, status,
                         "a request with an empty last entry must join the socket "
                         f"peer's bucket and be refused when it is full; got {status}")

    def test_empty_header_value_shares_socket_peer_bucket(self):
        status = self._hold_mixed_then_extra(
            [None, None, "", ""], None)
        self.assertEqual(429, status,
                         "an empty X-Forwarded-For header must share the socket "
                         f"peer's bucket; fifth got {status}")

    def test_two_different_unparseable_last_entries_do_not_share_bucket(self):
        status = self._hold_mixed_then_extra(
            ["1.1.1.1, bogus-one"] * 4, "1.1.1.1, bogus-two")
        self.assertNotEqual(429, status,
                            "control: two different unparseable last entries must not "
                            "share a bucket")

    def test_same_unparseable_last_entry_shares_bucket(self):
        status = self._hold_mixed_then_extra(
            ["1.1.1.1, bogus-one"] * 4, "9.9.9.9, bogus-one")
        self.assertEqual(429, status,
                         "an unparseable last entry is its own bucket keyed by the raw "
                         f"string, so the same string must share it; got {status}")

    def test_empty_last_entry_no_raise(self):
        start = self._run_single("1.2.3.4, ")
        self.assertIsNotNone(start,
                             "empty last entry must produce a response without raising")

    def test_unparseable_last_entry_no_raise(self):
        start = self._run_single("1.2.3.4, not-an-ip!!")
        self.assertIsNotNone(start,
                             "unparseable last entry must produce a response without raising")


# ---------------------------------------------------------------------------
# T9
# ---------------------------------------------------------------------------

class Test09AfterEndNewRequestAdmitted(unittest.TestCase):
    """T9: after request ends, new one admitted; bucket removed from inflight."""

    def _run_one_then_new(self, end_mode):
        wrap_app = _load_wrap_app()
        try:
            from armonica.server import InflightLimitMiddleware
        except (ImportError, AttributeError):
            raise AssertionError("InflightLimitMiddleware not present")
        stub = _RecordApp()
        inner = wrap_app(stub, max_body=65536, read_timeout=0.3, per_address=4)
        node = inner
        inflight_mw = None
        for _ in range(10):
            if isinstance(node, InflightLimitMiddleware):
                inflight_mw = node
                break
            node = getattr(node, "app", None)
            if node is None:
                break
        self.assertIsNotNone(inflight_mw, "InflightLimitMiddleware must be in wrap_app chain")

        ADDR = "9.9.9.9"
        result = {}

        async def run():
            if end_mode == "complete":
                async def rcv_first():
                    return {"type": "http.request", "body": b"x", "more_body": False}
            elif end_mode == "timeout":
                async def rcv_first():
                    await asyncio.sleep(10)
                    return {"type": "http.request", "body": b"x", "more_body": False}
            else:
                async def rcv_first():
                    return {"type": "http.disconnect"}

            scope = _make_scope("/login", xff=ADDR)
            sl = []
            async def snd1(m): sl.append(m)
            await asyncio.wait_for(inner(scope, rcv_first, snd1), timeout=5.0)

            scope2 = _make_scope("/login", xff=ADDR)
            sl2 = []
            async def snd2(m): sl2.append(m)
            async def rcv2():
                return {"type": "http.request", "body": b"x", "more_body": False}
            await asyncio.wait_for(inner(scope2, rcv2, snd2), timeout=5.0)
            st2 = next((m for m in sl2 if m["type"] == "http.response.start"), None)
            result["second"] = st2["status"] if st2 else None
            result["bucket_in_table"] = ADDR in inflight_mw.inflight

        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(run(), timeout=15.0))
        return result

    def test_after_completion_new_request_admitted(self):
        r = self._run_one_then_new("complete")
        self.assertNotEqual(429, r["second"],
                            "after completion, new request must be admitted")
        self.assertFalse(r["bucket_in_table"],
                         "after count reaches zero, bucket must be removed from inflight")

    def test_after_timeout_new_request_admitted(self):
        r = self._run_one_then_new("timeout")
        self.assertNotEqual(429, r["second"],
                            "after timeout, new request must be admitted")
        self.assertFalse(r["bucket_in_table"],
                         "after count reaches zero, bucket must be removed from inflight")

    def test_after_disconnect_new_request_admitted(self):
        r = self._run_one_then_new("disconnect")
        self.assertNotEqual(429, r["second"],
                            "after disconnect, new request must be admitted")
        self.assertFalse(r["bucket_in_table"],
                         "after count reaches zero, bucket must be removed from inflight")


# ---------------------------------------------------------------------------
# T10
# ---------------------------------------------------------------------------

class Test10VettedRequestsNeverCounted(unittest.TestCase):
    """T10: vetted /mcp requests are never counted."""

    def test_ten_inflight_allowed_mcp_all_admitted(self):
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)
        gate = asyncio.Event()
        statuses = []

        async def run():
            async def req():
                scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
                sl = []
                async def snd(m): sl.append(m)
                async def rcv():
                    await gate.wait()
                    return {"type": "http.request", "body": b"x", "more_body": False}
                await app(scope, rcv, snd)
                st = next((m for m in sl if m["type"] == "http.response.start"), None)
                statuses.append(st["status"] if st else None)

            tasks = [asyncio.create_task(req()) for _ in range(10)]
            await asyncio.sleep(0.05)
            gate.set()
            await asyncio.gather(*tasks)

        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(run(), timeout=15.0))

        four29 = [s for s in statuses if s == 429]
        self.assertEqual(0, len(four29),
                         f"vetted /mcp requests must never be counted; got {len(four29)} 429s "
                         f"out of {len(statuses)}")


# ---------------------------------------------------------------------------
# T11
# ---------------------------------------------------------------------------

class Test11RefusalCarriesConnectionClose(unittest.TestCase):
    """T11: each refusal carries Connection: close; 200 does not."""

    def _get_conn_hdr(self, scope, rcv_fn, **stack_kw):
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, **{"max_body": 65536, "read_timeout": 0.3, "per_address": 4, **stack_kw})
        sent = []
        async def snd(m): sent.append(m)
        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(app(scope, rcv_fn, snd), timeout=5.0))
        start = next((m for m in sent if m["type"] == "http.response.start"), None)
        if start is None:
            return None, None
        hdrs = {k.decode().lower(): v.decode().lower() for k, v in start.get("headers", [])}
        return start["status"], hdrs.get("connection", "")

    def test_403_carries_connection_close(self):
        scope = _make_scope("/mcp", xff=OUTSIDE_ADDR)
        async def rcv():
            return {"type": "http.request", "body": b"", "more_body": False}
        status, conn = self._get_conn_hdr(scope, rcv)
        self.assertEqual(403, status)
        self.assertEqual("close", conn, f"403 must carry Connection: close, got {conn!r}")

    def test_408_carries_connection_close(self):
        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        async def rcv():
            await asyncio.sleep(10)
            return {"type": "http.request", "body": b"", "more_body": False}
        status, conn = self._get_conn_hdr(scope, rcv)
        self.assertEqual(408, status)
        self.assertEqual("close", conn, f"408 must carry Connection: close, got {conn!r}")

    def test_413_carries_connection_close(self):
        scope = _make_scope_with_clen("/login", 999_999)
        async def rcv():
            return {"type": "http.request", "body": b"x" * 100, "more_body": False}
        status, conn = self._get_conn_hdr(scope, rcv, max_body=256)
        self.assertEqual(413, status)
        self.assertEqual("close", conn, f"413 must carry Connection: close, got {conn!r}")

    def test_body_cap_streamed_413_carries_connection_close(self):
        # No declared length: the cap trips on the streamed total.
        scope = _make_scope("/login")
        chunks = [b"x" * 200, b"y" * 200]
        async def rcv():
            if chunks:
                c = chunks.pop(0)
                return {"type": "http.request", "body": c, "more_body": bool(chunks)}
            return {"type": "http.disconnect"}
        status, conn = self._get_conn_hdr(scope, rcv, max_body=256)
        self.assertEqual(413, status)
        self.assertEqual("close", conn,
                         f"the body cap's streamed 413 must carry Connection: close, got {conn!r}")

    def test_token_form_413_carries_connection_close(self):
        # An allowed address posts a /token form over 64 KB. max_body is well
        # above the form, so the body cap does not answer first: the 413 is
        # TokenNormalizeMiddleware's own.
        form = b"client_id=a&client_secret=" + b"s" * 70_000
        self.assertGreater(len(form), 64 * 1024)
        scope = _make_scope_with_clen("/token", len(form), xff=ALLOWED_ADDR)
        sent_once = []
        async def rcv():
            if not sent_once:
                sent_once.append(1)
                return {"type": "http.request", "body": form, "more_body": False}
            return {"type": "http.disconnect"}
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=1_000_000, read_timeout=5.0, per_address=4)
        sent = []
        async def snd(m): sent.append(m)
        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(app(scope, rcv, snd), timeout=5.0))
        start = next((m for m in sent if m["type"] == "http.response.start"), None)
        self.assertIsNotNone(start, "the /token form over 64 KB must be answered")
        self.assertEqual(413, start["status"],
                         f"a /token form over 64 KB must get TokenNormalize's 413, got {start['status']}")
        self.assertEqual(0, stub.calls, "the app must not be called for an oversized /token form")
        hdrs = {k.decode().lower(): v.decode().lower() for k, v in start.get("headers", [])}
        self.assertEqual("close", hdrs.get("connection", ""),
                         "TokenNormalizeMiddleware's 413 must carry Connection: close, "
                         f"got {hdrs.get('connection', '')!r}")

    def test_429_carries_connection_close(self):
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)
        gate = asyncio.Event()
        result = {}

        async def run():
            async def held():
                scope = _make_scope("/login", xff=OUTSIDE_ADDR)
                sl = []
                async def snd(m): sl.append(m)
                async def rcv():
                    await gate.wait()
                    return {"type": "http.request", "body": b"x", "more_body": False}
                await app(scope, rcv, snd)

            tasks = [asyncio.create_task(held()) for _ in range(4)]
            await asyncio.sleep(0.05)

            scope5 = _make_scope("/login", xff=OUTSIDE_ADDR)
            s5 = []
            async def snd5(m): s5.append(m)
            async def rcv5():
                return {"type": "http.request", "body": b"x", "more_body": False}
            await asyncio.wait_for(app(scope5, rcv5, snd5), timeout=3.0)
            st5 = next((m for m in s5 if m["type"] == "http.response.start"), None)
            if st5:
                hdrs = {k.decode().lower(): v.decode().lower() for k, v in st5.get("headers", [])}
                result["status"] = st5["status"]
                result["connection"] = hdrs.get("connection", "")
            gate.set()
            await asyncio.gather(*tasks)

        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(run(), timeout=15.0))

        self.assertEqual(429, result.get("status"))
        self.assertEqual("close", result.get("connection"),
                         f"429 must carry Connection: close, got {result.get('connection')!r}")

    def test_200_does_not_carry_connection_close(self):
        scope = _make_scope("/login")
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=0.3, per_address=4)
        sent = []
        async def snd(m): sent.append(m)
        async def rcv():
            return {"type": "http.request", "body": b"x", "more_body": False}
        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(app(scope, rcv, snd), timeout=3.0))
        start = next((m for m in sent if m["type"] == "http.response.start"), None)
        self.assertIsNotNone(start)
        self.assertEqual(200, start["status"])
        hdrs = {k.decode().lower(): v.decode().lower() for k, v in start.get("headers", [])}
        self.assertNotEqual("close", hdrs.get("connection", ""),
                            "200 response must not carry Connection: close")


# ---------------------------------------------------------------------------
# T12
# ---------------------------------------------------------------------------

class Test12EntryPointPassesLimitConcurrency(unittest.TestCase):
    """T12: cmd_serve passes limit_concurrency to uvicorn; helper fallbacks."""

    def _make_state(self, tmp):
        from armonica.auth import hash_passphrase, preregister_client
        state = Path(tmp) / "state"
        state.mkdir()
        (state / "passphrase.json").write_text(json.dumps(hash_passphrase("x" * 24)))
        preregister_client(state)
        vault = Path(tmp) / "vault"
        vault.mkdir()
        return state, vault

    def _serve(self, extra_env=None):
        cmd_serve = _load_cmd_serve()
        import argparse
        with tempfile.TemporaryDirectory() as tmp:
            state, vault = self._make_state(tmp)
            env = {
                "VAULT_ROOT": str(vault),
                "PUBLIC_URL": "https://vault.example.com",
                "STATE_DIR": str(state),
            }
            if extra_env:
                env.update(extra_env)
            clean = {k: v for k, v in os.environ.items()
                     if not k.startswith(("IP_", "ALLOW_LOCAL", "BODY_READ_TIMEOUT",
                                          "PER_ADDRESS_INFLIGHT", "MAX_INFLIGHT"))}
            clean.update(env)
            with mock.patch.dict(os.environ, clean, clear=True):
                with mock.patch("uvicorn.run") as mock_run:
                    with mock.patch("armonica.logs.stamp_root"):
                        with mock.patch("armonica.logs.uvicorn_log_config", return_value={}):
                            try:
                                cmd_serve(argparse.Namespace())
                            except SystemExit:
                                pass
                return mock_run

    def _helper_value(self, helper, var, raw):
        """Call a zero-argument env helper with var=raw. An exception is
        reported as a value so one bad input does not hide the others."""
        with mock.patch.dict(os.environ, {var: raw}, clear=False):
            try:
                return helper()
            except Exception as exc:  # noqa: BLE001 - the test reports it
                return f"raised {type(exc).__name__}: {exc}"

    def _check_fallbacks(self, helper, var, bad_values, default):
        wrong = []
        for raw in bad_values:
            got = self._helper_value(helper, var, raw)
            if got != default:
                wrong.append(f"{var}={raw!r} gave {got!r}")
        self.assertEqual([], wrong,
                         f"{var} must fall back to {default} on every bad value; "
                         + "; ".join(wrong))

    def test_limit_concurrency_default_64(self):
        _load_body_timeout_helpers()
        mock_run = self._serve()
        self.assertTrue(mock_run.called, "uvicorn.run must have been called")
        kw = mock_run.call_args[1]
        self.assertIn("limit_concurrency", kw,
                      "uvicorn.run must be called with limit_concurrency keyword")
        self.assertEqual(64, kw["limit_concurrency"],
                         f"default limit_concurrency must be 64, got {kw['limit_concurrency']}")

    def test_limit_concurrency_env_override(self):
        mock_run = self._serve({"MAX_INFLIGHT": "32"})
        self.assertTrue(mock_run.called)
        kw = mock_run.call_args[1]
        self.assertEqual(32, kw.get("limit_concurrency"),
                         f"MAX_INFLIGHT=32 must set limit_concurrency=32, got {kw.get('limit_concurrency')}")

    def test_limit_concurrency_bad_values_fall_back_to_64(self):
        _load_body_timeout_helpers()
        wrong = []
        for raw in ("0", "-1", "2.5", "abc"):
            try:
                mock_run = self._serve({"MAX_INFLIGHT": raw})
            except Exception as exc:  # noqa: BLE001 - reported below
                wrong.append(f"MAX_INFLIGHT={raw!r} raised {type(exc).__name__}: {exc}")
                continue
            if not mock_run.called:
                wrong.append(f"MAX_INFLIGHT={raw!r}: uvicorn.run was not called")
                continue
            got = mock_run.call_args[1].get("limit_concurrency")
            if got != 64:
                wrong.append(f"MAX_INFLIGHT={raw!r} gave limit_concurrency={got!r}")
        self.assertEqual([], wrong,
                         "a bad MAX_INFLIGHT must reach uvicorn as limit_concurrency=64; "
                         + "; ".join(wrong))

    def test_body_read_timeout_half_second(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"BODY_READ_TIMEOUT": "0.5"}, clear=False):
            self.assertAlmostEqual(0.5, brt(), delta=0.001)

    def test_body_read_timeout_fallback_zero(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"BODY_READ_TIMEOUT": "0"}, clear=False):
            self.assertAlmostEqual(10.0, brt(), delta=0.001)

    def test_body_read_timeout_fallback_negative(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"BODY_READ_TIMEOUT": "-1"}, clear=False):
            self.assertAlmostEqual(10.0, brt(), delta=0.001)

    def test_body_read_timeout_fallback_non_number(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"BODY_READ_TIMEOUT": "abc"}, clear=False):
            self.assertAlmostEqual(10.0, brt(), delta=0.001)

    def test_body_read_timeout_fallback_inf(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        got = self._helper_value(brt, "BODY_READ_TIMEOUT", "inf")
        self.assertEqual(10.0, got,
                         f"BODY_READ_TIMEOUT=inf must fall back to 10 (an infinite deadline "
                         f"is the hole itself), got {got!r}")

    def test_body_read_timeout_fallback_nan(self):
        _, brt, _, _ = _load_body_timeout_helpers()
        got = self._helper_value(brt, "BODY_READ_TIMEOUT", "nan")
        self.assertEqual(10.0, got,
                         f"BODY_READ_TIMEOUT=nan must fall back to 10, got {got!r}")

    def test_per_address_inflight_reads_env(self):
        _, _, pai, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"PER_ADDRESS_INFLIGHT": "8"}, clear=False):
            self.assertEqual(8, pai())

    def test_per_address_inflight_fallback(self):
        _, _, pai, _ = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"PER_ADDRESS_INFLIGHT": "not-a-number"}, clear=False):
            self.assertEqual(4, pai())

    def test_per_address_inflight_bad_values_fall_back_to_4(self):
        _, _, pai, _ = _load_body_timeout_helpers()
        self._check_fallbacks(pai, "PER_ADDRESS_INFLIGHT", ("0", "-1", "2.5", "abc"), 4)

    def test_max_inflight_reads_env(self):
        _, _, _, mi = _load_body_timeout_helpers()
        with mock.patch.dict(os.environ, {"MAX_INFLIGHT": "32"}, clear=False):
            self.assertEqual(32, mi())

    def test_max_inflight_bad_values_fall_back_to_64(self):
        _, _, _, mi = _load_body_timeout_helpers()
        self._check_fallbacks(mi, "MAX_INFLIGHT", ("0", "-1", "2.5", "abc"), 64)


# ---------------------------------------------------------------------------
# T13
# ---------------------------------------------------------------------------

class Test13NonAllowedOversizedBody(unittest.TestCase):
    """T13: non-allowed address with oversized declared length gets 403 on /mcp, 413 on /login."""

    def test_nonallowed_oversized_mcp_gets_403(self):
        scope = _make_scope_with_clen("/mcp", 2_000_000, xff=OUTSIDE_ADDR)
        async def rcv():
            return {"type": "http.request", "body": b"x", "more_body": False}
        status, _, _, _ = _run_stack(scope, rcv, max_body=1024, read_timeout=0.3)
        self.assertEqual(403, status,
                         f"non-allowed oversized /mcp must 403 (IP check first), got {status}")

    def test_nonallowed_oversized_login_gets_413(self):
        scope = _make_scope_with_clen("/login", 2_000_000, xff=OUTSIDE_ADDR)
        async def rcv():
            return {"type": "http.request", "body": b"x" * 100, "more_body": False}
        status, _, _, _ = _run_stack(scope, rcv, max_body=1024, read_timeout=0.3)
        self.assertEqual(413, status,
                         f"non-allowed oversized /login must 413 (/login bypasses IP check), got {status}")


# ---------------------------------------------------------------------------
# T14
# ---------------------------------------------------------------------------

class Test14NoXffSharesSocketPeerBucket(unittest.TestCase):
    """T14: no XFF -- requests share socket-peer bucket; fifth gets 429."""

    def test_no_xff_fifth_held_login_429(self):
        status = _hold_n_then_extra(
            "/login",
            [None] * 4,
            None,
            client=("5.5.5.5", 9000),
            extra_client=("5.5.5.5", 9001),
        )
        self.assertEqual(429, status,
                         f"no-XFF requests from same socket peer must share bucket; "
                         f"fifth must 429, got {status}")


# ---------------------------------------------------------------------------
# T15
# ---------------------------------------------------------------------------

class Test15TwoXffLinesLastLineLastEntry(unittest.TestCase):
    """T15: two XFF header lines -- bucket uses last entry of LAST line."""

    def _run(self, held_xffs_lines, extra_xffs_lines):
        wrap_app = _load_wrap_app()
        stub = _RecordApp()
        app = wrap_app(stub, max_body=65536, read_timeout=5.0, per_address=4)
        gate = asyncio.Event()
        result = {}

        def _scope_multi(xff_lines):
            scope = _make_scope("/login", xff=None)
            for line in xff_lines:
                scope["headers"].append((b"x-forwarded-for", line.encode()))
            return scope

        async def run():
            async def held():
                sc = _scope_multi(held_xffs_lines)
                sl = []
                async def snd(m): sl.append(m)
                async def rcv():
                    await gate.wait()
                    return {"type": "http.request", "body": b"x", "more_body": False}
                await app(sc, rcv, snd)

            tasks = [asyncio.create_task(held()) for _ in range(4)]
            await asyncio.sleep(0.05)

            sc5 = _scope_multi(extra_xffs_lines)
            s5 = []
            async def snd5(m): s5.append(m)
            async def rcv5():
                return {"type": "http.request", "body": b"x", "more_body": False}
            await asyncio.wait_for(app(sc5, rcv5, snd5), timeout=3.0)
            st5 = next((m for m in s5 if m["type"] == "http.response.start"), None)
            result["status"] = st5["status"] if st5 else None
            gate.set()
            await asyncio.gather(*tasks)

        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(run(), timeout=15.0))
        return result.get("status")

    def test_last_line_last_entry_determines_bucket(self):
        # All five: second (last) line last entry = "7.7.7.7"
        status = self._run(
            held_xffs_lines=["1.1.1.1", "2.2.2.2, 7.7.7.7"],
            extra_xffs_lines=["3.3.3.3", "4.4.4.4, 7.7.7.7"],
        )
        self.assertEqual(429, status, "last-line last-entry must determine bucket")

    def test_control_first_line_read_would_give_wrong_result(self):
        # Held: first line "9.9.9.9", second line last="10.0.0.1"
        # Extra: first line "9.9.9.9", second line last="10.0.0.2"
        # If impl reads first line, they share bucket => 429. Correct impl => not 429.
        status = self._run(
            held_xffs_lines=["9.9.9.9", "2.2.2.2, 10.0.0.1"],
            extra_xffs_lines=["9.9.9.9", "2.2.2.2, 10.0.0.2"],
        )
        self.assertNotEqual(429, status,
                            "control: different second-line last entries must NOT share bucket")


# ---------------------------------------------------------------------------
# T16
# ---------------------------------------------------------------------------

class Test16StallOnMadeUpPath(unittest.TestCase):
    """T16: stalled/dripping body on made-up path gets 408; complete body reaches app."""

    def test_stall_on_made_up_path_408(self):
        scope = _make_scope("/no-such-path")
        async def rcv():
            await asyncio.sleep(10)
            return {"type": "http.request", "body": b"x", "more_body": False}
        status, _, _, _ = _run_stack(scope, rcv, read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status,
                         f"stalled body on /no-such-path must 408, got {status}")

    def test_drip_on_made_up_path_408(self):
        cnt = []
        scope = _make_scope("/no-such-path")
        async def rcv():
            if len(cnt) < 10:
                await asyncio.sleep(0.1)
                cnt.append(1)
                return {"type": "http.request", "body": b"x", "more_body": True}
            return {"type": "http.disconnect"}
        status, _, _, _ = _run_stack(scope, rcv, read_timeout=0.3, max_body=65536)
        self.assertEqual(408, status,
                         f"dripping body on /no-such-path past deadline must 408, got {status}")

    def test_complete_body_on_made_up_path_reaches_app(self):
        scope = _make_scope("/no-such-path")
        async def rcv():
            return {"type": "http.request", "body": b"payload", "more_body": False}
        status, _, app_calls, _ = _run_stack(scope, rcv, read_timeout=0.3, max_body=65536)
        self.assertGreaterEqual(app_calls, 1,
                                "control: complete body on /no-such-path must reach stub app")


# ---------------------------------------------------------------------------
# T17
# ---------------------------------------------------------------------------

class Test17DeadlineEndsAtBody(unittest.TestCase):
    """T17: deadline stops at body handoff; second receive() after handoff is not cut off."""

    def test_post_body_receive_not_under_deadline(self):
        wrap_app = _load_wrap_app()
        got_second = []
        err_holder = []

        async def waiting_app(scope, receive, send):
            await receive()  # the body
            try:
                msg2 = await asyncio.wait_for(receive(), timeout=2.0)
                got_second.append(msg2)
            except asyncio.TimeoutError:
                err_holder.append("second receive timed out")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        app = wrap_app(waiting_app, max_body=65536, read_timeout=0.3, per_address=4)

        body_sent = []
        async def rcv():
            if not body_sent:
                body_sent.append(1)
                return {"type": "http.request", "body": b"payload", "more_body": False}
            await asyncio.sleep(0.6)
            return {"type": "http.disconnect"}

        scope = _make_scope("/mcp", xff=ALLOWED_ADDR)
        sent = []
        async def snd(m): sent.append(m)
        with mock.patch.dict(os.environ, _base_env(), clear=True):
            asyncio.run(asyncio.wait_for(app(scope, rcv, snd), timeout=5.0))

        start = next((m for m in sent if m["type"] == "http.response.start"), None)
        self.assertIsNotNone(start)
        self.assertEqual(200, start["status"],
                         "second receive() after body must not trigger a 408")
        self.assertEqual(1, len(got_second),
                         "stub app must have received the second message")
        self.assertEqual(0, len(err_holder),
                         f"second receive must not time out: {err_holder}")


# ---------------------------------------------------------------------------
# T18
# ---------------------------------------------------------------------------

class Test18AllowlistOffOrLocalFifthGets429(unittest.TestCase):
    """T18: unvetted modes still count toward the per-address cap."""

    def test_allowlist_off_fifth_mcp_gets_429(self):
        status = _hold_n_then_extra(
            "/mcp",
            [OUTSIDE_ADDR] * 4,
            OUTSIDE_ADDR,
            env_extra={"IP_ALLOWLIST": "0"},
        )
        self.assertEqual(429, status,
                         f"IP_ALLOWLIST=0: fifth held /mcp must 429, got {status}")

    def test_allow_local_fifth_loopback_no_xff_gets_429(self):
        status = _hold_n_then_extra(
            "/mcp",
            [None] * 4,
            None,
            client=("127.0.0.1", 9000),
            extra_client=("127.0.0.1", 9001),
            env_extra={"ALLOW_LOCAL": "1"},
        )
        self.assertEqual(429, status,
                         f"ALLOW_LOCAL=1: fifth held loopback /mcp must 429, got {status}")


# ---------------------------------------------------------------------------
# T19
# ---------------------------------------------------------------------------

class Test19WalkAppChain(unittest.TestCase):
    """T19: build_app result .app chain order."""

    def test_build_app_layer_order(self):
        _load_wrap_app()
        _load_inflight_cls()

        try:
            from armonica.server import (
                IPAllowlistMiddleware,
                InflightLimitMiddleware,
                BodyLimitMiddleware,
                TokenNormalizeMiddleware,
                build_app,
                Config,
            )
        except (ImportError, AttributeError) as exc:
            raise AssertionError(
                f"Cannot load middleware classes or build_app: {exc}"
            ) from exc

        from armonica.auth import hash_passphrase, preregister_client

        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "vault"
            vault.mkdir()
            state = Path(tmp) / "state"
            state.mkdir()
            (state / "passphrase.json").write_text(json.dumps(hash_passphrase("x" * 24)))
            preregister_client(state)
            cfg = Config(
                vault_root=vault,
                public_url="https://vault-test.example",
                state_dir=state,
            )
            app = build_app(cfg)

        order = []
        node = app
        for _ in range(20):
            order.append(type(node).__name__)
            node = getattr(node, "app", None)
            if node is None:
                break

        expected = [
            "IPAllowlistMiddleware",
            "InflightLimitMiddleware",
            "BodyLimitMiddleware",
            "TokenNormalizeMiddleware",
        ]
        found = []
        for name in expected:
            if name in order:
                found.append((name, order.index(name)))
        found.sort(key=lambda x: x[1])

        self.assertEqual(len(expected), len(found),
                         f"all four middleware must be in .app chain; found {[f[0] for f in found]} "
                         f"in chain {order}")
        actual = [f[0] for f in found]
        self.assertEqual(expected, actual,
                         f"middleware must be in order {expected}; "
                         f"got {actual} (full chain: {order})")

    # -- build_app must obey the environment, not just have the right order --

    def _build_real_app(self, tmp, env):
        _load_wrap_app()
        try:
            from armonica.server import Config, build_app
        except (ImportError, AttributeError) as exc:
            raise AssertionError(f"Cannot load build_app or Config: {exc}") from exc
        from armonica.auth import hash_passphrase, preregister_client
        vault = Path(tmp) / "vault"
        vault.mkdir()
        state = Path(tmp) / "state"
        state.mkdir()
        (state / "passphrase.json").write_text(json.dumps(hash_passphrase("x" * 24)))
        preregister_client(state)
        cfg = Config(vault_root=vault, public_url="https://vault-test.example",
                     state_dir=state)
        # The settings are in the environment BEFORE build_app is called.
        base = _base_env()
        for k in ("BODY_READ_TIMEOUT", "PER_ADDRESS_INFLIGHT", "MAX_INFLIGHT"):
            base.pop(k, None)
        base.update(env)
        patcher = mock.patch.dict(os.environ, base, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        return build_app(cfg)

    def test_build_app_obeys_body_read_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_real_app(tmp, {"BODY_READ_TIMEOUT": "0.2"})
            scope = _make_scope("/login")
            sent = []
            async def snd(m): sent.append(m)
            async def rcv():
                await asyncio.sleep(30)
                return {"type": "http.request", "body": b"", "more_body": False}

            async def run():
                t0 = asyncio.get_running_loop().time()
                try:
                    await asyncio.wait_for(app(scope, rcv, snd), timeout=1.0)
                except asyncio.TimeoutError:
                    return None, asyncio.get_running_loop().time() - t0
                return next((m for m in sent if m["type"] == "http.response.start"), None), \
                    asyncio.get_running_loop().time() - t0

            start, elapsed = asyncio.run(run())
            self.assertIsNotNone(
                start,
                "build_app's result did not answer a stalled /login body within one "
                "second with BODY_READ_TIMEOUT=0.2: build_app must pass "
                "_body_read_timeout() to the stack")
            self.assertEqual(408, start["status"],
                             f"stalled /login body with BODY_READ_TIMEOUT=0.2 must 408, got {start['status']}")

    def test_build_app_obeys_per_address_inflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_real_app(tmp, {"PER_ADDRESS_INFLIGHT": "2"})

            async def run():
                gate = asyncio.Event()  # never set: held bodies stay held

                async def held():
                    sc = _make_scope("/login", xff=OUTSIDE_ADDR)
                    async def snd(m): pass
                    async def rcv():
                        await gate.wait()
                        return {"type": "http.request", "body": b"x", "more_body": False}
                    await app(sc, rcv, snd)

                tasks = [asyncio.create_task(held()) for _ in range(2)]
                await asyncio.sleep(0.1)
                sc3 = _make_scope("/login", xff=OUTSIDE_ADDR)
                s3 = []
                async def snd3(m): s3.append(m)
                async def rcv3():
                    await gate.wait()
                    return {"type": "http.request", "body": b"x", "more_body": False}
                try:
                    await asyncio.wait_for(app(sc3, rcv3, snd3), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
                finally:
                    for t in tasks:
                        t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                return next((m for m in s3 if m["type"] == "http.response.start"), None)

            start = asyncio.run(asyncio.wait_for(run(), timeout=10.0))
            self.assertIsNotNone(
                start,
                "build_app's result admitted a third held /login from one address with "
                "PER_ADDRESS_INFLIGHT=2: build_app must pass _per_address_inflight() "
                "to the stack")
            self.assertEqual(429, start["status"],
                             f"third held /login with PER_ADDRESS_INFLIGHT=2 must 429, got {start['status']}")


if __name__ == "__main__":
    unittest.main()
