"""Tests for the BTQ testnet faucet. No node required."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import bech32
import claim
import faucet

ROOT = Path(__file__).resolve().parent
TXID = "11" * 32


class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, request_handler, app=None):
        self.app = app
        super().__init__(server_address, request_handler)


class FakeRpc(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        self.server.calls.append((self.path, body.get("method"), body.get("params")))
        expected = "Basic " + base64.b64encode(b"faucet:faucet-test-password").decode("ascii")
        if self.headers.get("Authorization") != expected:
            self._send(401, {"result": None, "error": "bad auth faucet-test-password"})
            return
        method = body.get("method")
        if method == "getblockchaininfo":
            chain = "main" if self.server.mode == "main" else "test"
            self._send(200, {"result": {"chain": chain}, "error": None, "id": "faucet"})
            return
        if method == "validateaddress":
            address = body["params"][0]
            valid = isinstance(address, str) and address.startswith("tbtq1")
            self._send(
                200,
                {
                    "result": {
                        "isvalid": valid,
                        "address": address if valid else None,
                        "error": None if valid else "invalid",
                    },
                    "error": None,
                    "id": "faucet",
                },
            )
            return
        if method == "getbalances":
            if self.path != "/wallet/faucet":
                self._send(500, {"result": None, "error": {"code": -18, "message": "wallet"}, "id": "faucet"})
                return
            self._send(200, {"result": {"mine": {"trusted": self.server.balance}}, "error": None, "id": "faucet"})
            return
        if method == "sendtoaddress":
            self.server.sent.append(body.get("params"))
            if self.server.mode == "drop-send":
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            if self.server.mode == "send-fail":
                self._send(200, {"result": None, "error": {"code": -6, "message": "funds"}, "id": "faucet"})
                return
            self._send(200, {"result": TXID, "error": None, "id": "faucet"})
            return
        if method in ("walletpassphrase", "walletlock"):
            self.server.wallet_calls.append(method)
            self._send(200, {"result": None, "error": None, "id": "faucet"})
            return
        self._send(200, {"result": None, "error": {"code": -32601, "message": "method"}, "id": "faucet"})


def witness(hrp: str, version: int, size: int, fill: int = 1) -> str:
    return bech32.encode_witness(hrp, version, bytes([fill]) * size)


class OddJson(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        self._reply(b"[]")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        self.rfile.read(length)
        self._reply(b"null")

    def _reply(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FaucetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.rpc = ReuseServer(("127.0.0.1", 0), FakeRpc)
        self.rpc.calls = []
        self.rpc.sent = []
        self.rpc.wallet_calls = []
        self.rpc.balance = 25
        self.rpc.mode = "ok"
        self.rpc_thread = threading.Thread(target=self.rpc.serve_forever, daemon=True)
        self.rpc_thread.start()
        self.rpc_url = f"http://127.0.0.1:{self.rpc.server_address[1]}"
        self.app = faucet.Faucet(self.config())
        self.http = ReuseServer(("127.0.0.1", 0), faucet.Handler, self.app)
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        self.address = witness("tbtq", 0, 20, 2)
        self.other = witness("tbtq", 2, 32, 9)

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.rpc.shutdown()
        self.rpc.server_close()
        self.app.close()
        self.tmp.cleanup()

    def config(self, **extra):
        env = {
            "FAUCET_SECRET": "s" * 32,
            "BTQ_RPC_URL": self.rpc_url,
            "BTQ_RPC_USER": "faucet",
            "BTQ_RPC_PASSWORD": "faucet-test-password",
            "BTQ_WALLET": "faucet",
            "FAUCET_POW_BITS": "12",
            "FAUCET_ADDRESS_COOLDOWN": "3600",
            "FAUCET_IP_LIMIT": "5",
            "FAUCET_IP_WINDOW": "86400",
            "FAUCET_GLOBAL_HOURLY": "20",
            "FAUCET_AMOUNT": "0.1",
            "FAUCET_MIN": "0.001",
            "FAUCET_MAX": "0.1",
            "FAUCET_RESERVE": "0.05",
            "FAUCET_PASSWORD": "lab-password-1",
            "FAUCET_DB": str(Path(self.tmp.name) / "faucet.sqlite"),
            "FAUCET_CHAIN": "test",
            "FAUCET_HRP": "tbtq",
        }
        env.update(extra)
        return faucet.parse_config(env)

    def restart(self, **extra):
        self.app.close()
        self.http.shutdown()
        self.http.server_close()
        self.app = faucet.Faucet(self.config(**extra))
        self.http = ReuseServer(("127.0.0.1", 0), faucet.Handler, self.app)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"

    def open(self, request):
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            try:
                return error.code, error.read(), error.headers
            finally:
                error.close()

    def post(self, path, payload, form=False, headers=None):
        if form:
            data = urllib.parse.urlencode(payload).encode("utf-8")
            content_type = "application/x-www-form-urlencoded"
            accept = "text/plain"
        else:
            data = json.dumps(payload).encode("utf-8")
            content_type = "application/json"
            accept = "application/json"
        request = urllib.request.Request(self.url + path, data=data, method="POST")
        request.add_header("Content-Type", content_type)
        request.add_header("Accept", accept)
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        status, body, hdrs = self.open(request)
        return status, body.decode("utf-8"), hdrs

    def raw(self, payload: bytes):
        with socket.create_connection(("127.0.0.1", self.http.server_address[1]), timeout=5) as sock:
            sock.sendall(payload)
            chunks = []
            while True:
                piece = sock.recv(4096)
                if not piece:
                    break
                chunks.append(piece)
        blob = b"".join(chunks)
        head, _, body = blob.partition(b"\r\n\r\n")
        status = int(head.split()[1])
        return status, body, head.decode("latin-1")

    def prove(self, address):
        request = urllib.request.Request(self.url + "/api/challenge?address=" + urllib.parse.quote(address))
        status, body, _hdrs = self.open(request)
        self.assertEqual(status, 200, body)
        challenge = json.loads(body)
        return challenge["token"], claim.solve(challenge["token"], challenge["bits"])

    def claim_pow(self, address, amount="0.1"):
        token, nonce = self.prove(address)
        return self.post("/api/claim", {"address": address, "amount": amount, "token": token, "nonce": nonce})

    def test_bech32_bip173_vector(self):
        hrp, encoding, data = bech32.decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        self.assertEqual(hrp, "bc")
        self.assertEqual(encoding, "bech32")
        self.assertEqual(data[0], 0)
        program = bech32.convertbits(data[1:], 5, 8, False)
        self.assertEqual(len(program), 20)
        self.assertEqual(bech32.encode(hrp, data, encoding), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    def test_refuses_mainnet_config(self):
        with self.assertRaises(SystemExit) as caught:
            faucet.parse_config({"FAUCET_CHAIN": "main"})
        self.assertIn("mainnet", str(caught.exception).lower())

    def test_page_is_a_pay_window(self):
        status, body, headers = self.open(urllib.request.Request(self.url + "/"))
        text = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("Coins for miners", text)
        self.assertIn('script src="/app.js"', text)
        self.assertNotIn("onclick", text)
        self.assertNotIn("<style", text)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Server"], "btq-faucet")
        self.assertNotIn("innerHTML", (ROOT / "static" / "app.js").read_text(encoding="utf-8"))

    def test_pow_claim_pays_once(self):
        status, body, _hdrs = self.claim_pow(self.address.upper())
        self.assertEqual(status, 200, body)
        payload = json.loads(body)
        self.assertEqual(payload["txid"], TXID)
        self.assertEqual(payload["amount"], "0.10000000")
        self.assertTrue(payload["address"].startswith("tbtq1"))
        self.assertEqual(self.rpc.sent, [[payload["address"], "0.10000000"]])
        self.assertTrue(all(path == "/wallet/faucet" for path, method, _params in self.rpc.calls if method == "sendtoaddress"))
        request = urllib.request.Request(self.url + "/api/challenge?address=" + urllib.parse.quote(self.address))
        again, body, _hdrs = self.open(request)
        text = body.decode("utf-8")
        self.assertEqual(again, 429, text)
        self.assertIn("already received", text)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_replayed_work_is_rejected(self):
        token, nonce = self.prove(self.address)
        first, _body, _hdrs = self.post("/api/claim", {"address": self.address, "token": token, "nonce": nonce})
        self.assertEqual(first, 200)
        wrong, body, _hdrs = self.post("/api/claim", {"address": self.other, "token": token, "nonce": nonce})
        self.assertEqual(wrong, 400, body)
        self.assertIn("not valid", body)
        replay, body, _hdrs = self.post("/api/claim", {"address": self.address, "token": token, "nonce": nonce})
        self.assertEqual(replay, 400, body)
        self.assertIn("already used", body)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_password_skips_connection_limit(self):
        self.restart(FAUCET_IP_LIMIT="1")
        first, _body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(first, 200)
        blocked, text, _hdrs = self.claim_pow(self.other)
        self.assertEqual(blocked, 429, text)
        self.assertIn("connection", text)
        third, body, _hdrs = self.post(
            "/claim",
            {"address": self.other, "password": "lab-password-1", "amount": "0.05"},
            form=True,
        )
        self.assertEqual(third, 200, body)
        self.assertIn("Sent 0.05000000 BTQ", body)
        self.assertNotIn("lab-password-1", body)

    def test_wrong_password_and_hidden_rpc_secret(self):
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "password": "not-the-password"})
        self.assertEqual(status, 401, body)
        self.assertNotIn("faucet-test-password", body)
        self.restart(BTQ_RPC_PASSWORD="wrong-password-value")
        status, body, _hdrs = self.claim_pow(self.other)
        self.assertEqual(status, 503, body)
        self.assertNotIn("wrong-password-value", body)
        self.assertNotIn("faucet-test-password", body)
        self.assertIn("cannot reach", body)

    def test_mainnet_node_is_not_paid(self):
        self.rpc.mode = "main"
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 503, body)
        self.assertEqual(self.rpc.sent, [])
        self.assertIn("test network", body)

    def test_low_balance_does_not_burn_the_address(self):
        self.rpc.balance = 0.01
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 503, body)
        self.assertEqual(self.rpc.sent, [])
        self.rpc.balance = 25
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 200, body)

    def test_rejects_other_networks_without_paying(self):
        cases = [
            (witness("qbtc", 0, 20, 3), "mainnet"),
            (witness("tdbt", 0, 20, 3), "legacy Dilithium"),
            (witness("qtb", 0, 20, 3), "different network"),
        ]
        before = len(self.rpc.calls)
        for address, snippet in cases:
            request = urllib.request.Request(self.url + "/api/challenge?address=" + urllib.parse.quote(address))
            status, body, _hdrs = self.open(request)
            text = body.decode("utf-8")
            self.assertEqual(status, 400, text)
            self.assertIn(snippet, text)
            self.assertNotIn(address, text)
        self.assertEqual(len(self.rpc.calls), before)
        broken = self.address[:-1] + ("p" if self.address[-1] != "p" else "q")
        status, body, _hdrs = self.post("/api/claim", {"address": broken, "token": "x", "nonce": "1"})
        self.assertEqual(status, 400, body)
        self.assertNotIn(broken, body)

    def test_cross_site_post_is_refused(self):
        status, body, _hdrs = self.post(
            "/claim",
            {"address": self.address, "password": "lab-password-1"},
            form=True,
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403, body)
        self.assertEqual(self.rpc.sent, [])

    def test_status_reports_balance(self):
        status, body, _hdrs = self.open(urllib.request.Request(self.url + "/api/status"))
        payload = json.loads(body)
        self.assertEqual(status, 200)
        self.assertTrue(payload["online"])
        self.assertEqual(payload["network"], "test")
        self.assertEqual(payload["hrp"], "tbtq")
        self.assertEqual(Decimal(payload["balance"]), Decimal("25"))
        self.assertTrue(payload["password_enabled"])
        self.assertNotIn("rpc", json.dumps(payload).lower())

    def test_status_is_cached_until_a_payment(self):
        self.rpc.calls.clear()
        first, body, _hdrs = self.open(urllib.request.Request(self.url + "/api/status"))
        second, _body, _hdrs = self.open(urllib.request.Request(self.url + "/api/status"))
        self.assertEqual(first, 200, body)
        self.assertEqual(second, 200)
        info = [call for call in self.rpc.calls if call[1] == "getblockchaininfo"]
        self.assertEqual(len(info), 1)
        self.claim_pow(self.address)
        self.rpc.calls.clear()
        self.open(urllib.request.Request(self.url + "/api/status"))
        info = [call for call in self.rpc.calls if call[1] == "getblockchaininfo"]
        self.assertEqual(len(info), 1)

    def test_static_and_health_stay_up_when_claims_are_busy(self):
        held = 0
        try:
            while self.app.slots.acquire(blocking=False):
                held += 1
            self.assertGreaterEqual(held, 32)
            page, _body, _hdrs = self.open(urllib.request.Request(self.url + "/"))
            health, health_body, _hdrs = self.open(urllib.request.Request(self.url + "/health"))
            self.assertEqual(page, 200)
            self.assertEqual(health, 200, health_body)
            status, body, hdrs = self.post("/api/claim", {"address": self.address, "password": "lab-password-1"})
            self.assertEqual(status, 429, body)
            self.assertIn("application/json", hdrs["Content-Type"])
            self.assertIn("busy", json.loads(body)["error"])
        finally:
            for _ in range(held):
                self.app.slots.release()

    def test_oversized_and_odd_requests_are_400(self):
        huge = urllib.request.Request(self.url + "/api/claim", data=b"x" * 5000, method="POST")
        huge.add_header("Content-Type", "application/json")
        huge.add_header("Accept", "application/json")
        status, body, hdrs = self.open(huge)
        self.assertEqual(status, 413, body)
        self.assertIn("application/json", hdrs["Content-Type"])
        self.assertIn("error", json.loads(body))
        query = "&".join(f"f{i}=1" for i in range(6))
        status, body, hdrs = self.open(urllib.request.Request(self.url + "/api/challenge?" + query))
        text = body.decode("utf-8")
        self.assertEqual(status, 400, text)
        self.assertIn("too many fields", text)
        self.assertIn("application/json", hdrs["Content-Type"])
        fields = {f"f{index}": "1" for index in range(13)}
        status, body, _hdrs = self.post("/api/claim", fields, form=True)
        self.assertEqual(status, 400, body)
        self.assertIn("too many fields", body)
        raw = (
            b"POST /api/claim HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Type: application/json\r\nAccept: application/json\r\n"
            b"Content-Length: \xb2\r\nConnection: close\r\n\r\n"
        )
        status, body, head = self.raw(raw)
        self.assertEqual(status, 400, body)
        self.assertIn("application/json", head)
        self.assertNotIn(b"Traceback", body)
        for amount in ("1e25", "NaN", "Infinity", "-Infinity"):
            status, body, _hdrs = self.post("/api/claim", {"address": self.address, "amount": amount})
            self.assertEqual(status, 400, body)
            self.assertIn("Amount", body)

    def test_head_health_and_rejected_method_keep_security_headers(self):
        status, body, hdrs = self.open(urllib.request.Request(self.url + "/health", method="HEAD"))
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertIn("default-src 'none'", hdrs["Content-Security-Policy"])
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        status, body, hdrs = self.open(urllib.request.Request(self.url + "/health", method="DELETE"))
        self.assertEqual(status, 501, body)
        self.assertIn("default-src 'none'", hdrs["Content-Security-Policy"])
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertNotIn(b"<html", body.lower())

    def test_sqlite_is_not_left_in_a_transaction(self):
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "password": "lab-password-1"})
        self.assertEqual(status, 200, body)
        self.assertFalse(self.app._db.in_transaction)
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "password": "lab-password-1"})
        self.assertEqual(status, 429, body)
        self.assertFalse(self.app._db.in_transaction)
        for _ in range(8):
            status, _body, _hdrs = self.post("/api/claim", {"address": self.other, "password": "wrong-password"})
            self.assertEqual(status, 401)
        status, body, _hdrs = self.post("/api/claim", {"address": self.other, "password": "lab-password-1"})
        self.assertEqual(status, 429, body)
        self.assertIn("password attempts", body)
        self.assertFalse(self.app._db.in_transaction)
        self.app._db.execute("UPDATE auth_failures SET failed_at = ?", (int(time.time()) - 3500,))
        self.app._db.commit()
        status, body, hdrs = self.post("/api/claim", {"address": self.other, "password": "lab-password-1"})
        self.assertEqual(status, 429, body)
        self.assertLess(int(hdrs["Retry-After"]), 200)
        self.assertGreater(int(hdrs["Retry-After"]), 1)

    def test_unknown_send_keeps_the_address_on_hold(self):
        self.rpc.mode = "drop-send"
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 503, body)
        self.assertIn("did not confirm", body)
        pending = self.app._db.execute(
            "SELECT COUNT(*) FROM claims WHERE txid IS NULL",
        ).fetchone()[0]
        self.assertEqual(pending, 1)
        self.rpc.mode = "ok"
        self.rpc.balance = 25
        request = urllib.request.Request(self.url + "/api/challenge?address=" + urllib.parse.quote(self.address))
        status, body, _hdrs = self.open(request)
        self.assertEqual(status, 429, body.decode("utf-8"))
        self.assertEqual(len(self.rpc.sent), 1)

    def test_hourly_cap_blocks_a_second_address(self):
        self.restart(FAUCET_GLOBAL_HOURLY="1")
        first, _body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(first, 200)
        request = urllib.request.Request(self.url + "/api/challenge?address=" + urllib.parse.quote(self.other))
        second, body, _hdrs = self.open(request)
        text = body.decode("utf-8")
        self.assertEqual(second, 429, text)
        self.assertIn("this hour", text)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_wallet_unlocks_and_locks_again(self):
        self.restart(BTQ_WALLET_PASSPHRASE="wallet-secret-pass")
        self.rpc.wallet_calls.clear()
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 200, body)
        self.assertEqual(self.rpc.wallet_calls, ["walletpassphrase", "walletlock"])
        self.rpc.mode = "send-fail"
        self.rpc.wallet_calls.clear()
        status, body, _hdrs = self.claim_pow(self.other)
        self.assertEqual(status, 503, body)
        self.assertEqual(self.rpc.wallet_calls, ["walletpassphrase", "walletlock"])
        left = self.app._db.execute("SELECT COUNT(*) FROM claims WHERE txid IS NULL").fetchone()[0]
        self.assertEqual(left, 0)

    def test_cookie_file_authenticates_the_node(self):
        cookie = Path(self.tmp.name) / ".cookie"
        cookie.write_text("faucet:faucet-test-password\n", encoding="utf-8")
        self.restart(BTQ_RPC_USER="", BTQ_RPC_PASSWORD="", BTQ_RPC_COOKIE=str(cookie))
        status, body, _hdrs = self.claim_pow(self.address)
        self.assertEqual(status, 200, body)
        missing = Path(self.tmp.name) / "missing.cookie"
        self.restart(BTQ_RPC_USER="", BTQ_RPC_PASSWORD="", BTQ_RPC_COOKIE=str(missing))
        with self.assertLogs(level="WARNING") as logs:
            status, body, _hdrs = self.claim_pow(self.other)
        self.assertEqual(status, 503, body)
        self.assertTrue(any("cookie unreadable" in line for line in logs.output))
        cookie.write_text("not-a-cookie", encoding="utf-8")
        self.restart(BTQ_RPC_USER="", BTQ_RPC_PASSWORD="", BTQ_RPC_COOKIE=str(cookie))
        self.rpc.sent.clear()
        status, body, _hdrs = self.claim_pow(self.other)
        self.assertEqual(status, 503, body)
        self.assertEqual(self.rpc.sent, [])

    def test_proxy_header_is_limited_by_ipv6_prefix(self):
        self.restart(FAUCET_TRUST_PROXY="1", FAUCET_IP_LIMIT="1")
        third = witness("tbtq", 0, 20, 4)
        fourth = witness("tbtq", 0, 20, 5)
        fifth = witness("tbtq", 0, 20, 6)

        def pay(address, header):
            token, nonce = self.prove(address)
            return self.post(
                "/api/claim",
                {"address": address, "token": token, "nonce": nonce},
                headers={"X-Real-IP": header},
            )

        status, body, _hdrs = pay(self.address, "2001:db8:1:2::1")
        self.assertEqual(status, 200, body)
        status, body, _hdrs = pay(self.other, "2001:db8:1:2::abcd")
        self.assertEqual(status, 429, body)
        status, body, _hdrs = pay(third, "2001:db8:9:9::1")
        self.assertEqual(status, 200, body)
        status, body, _hdrs = pay(fourth, "not-an-ip")
        self.assertEqual(status, 200, body)
        status, body, _hdrs = pay(fifth, "also-bad")
        self.assertEqual(status, 429, body)

    def test_simultaneous_claims_pay_once(self):
        barrier = threading.Barrier(2)
        results = []

        def run():
            barrier.wait()
            results.append(self.post("/api/claim", {"address": self.address, "password": "lab-password-1"}))

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        codes = sorted(item[0] for item in results)
        self.assertEqual(codes, [200, 429])
        self.assertEqual(len(self.rpc.sent), 1)

    def test_bad_witness_encoding_is_rejected(self):
        cases = [
            (0, 20, "bech32m"),
            (1, 32, "bech32"),
            (2, 20, "bech32m"),
            (3, 32, "bech32m"),
        ]
        before = len(self.rpc.calls)
        for version, size, encoding in cases:
            payload = bech32.convertbits([7] * size, 8, 5, True)
            address = bech32.encode("tbtq", [version] + payload, encoding)
            status, body, _hdrs = self.post("/api/claim", {"address": address, "token": "x", "nonce": "1"})
            self.assertEqual(status, 400, body)
        self.assertEqual(len(self.rpc.calls), before)

    def test_expired_challenge_and_bad_nonce(self):
        token, _nonce = self.prove(self.address)
        bad = "0"
        while faucet.leading_zero_bits(hashlib.sha256(f"{token}:{bad}".encode("ascii")).digest()) >= 12:
            bad = str(int(bad) + 1)
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "token": token, "nonce": bad})
        self.assertEqual(status, 400, body)
        self.assertIn("not valid", body)
        expires = int(time.time()) - 30
        ident = "ab" * 16
        signature = hmac.new(
            b"s" * 32,
            f"{self.address}|{expires}|12|{ident}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        expired = f"{expires}.12.{ident}.{signature}"
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "token": expired, "nonce": "1"})
        self.assertEqual(status, 400, body)
        self.assertIn("expired", body)

    def test_password_is_refused_when_the_faucet_has_none(self):
        self.restart(FAUCET_PASSWORD="")
        status, body, _hdrs = self.open(urllib.request.Request(self.url + "/api/status"))
        payload = json.loads(body)
        self.assertEqual(status, 200)
        self.assertFalse(payload["password_enabled"])
        status, body, _hdrs = self.post("/api/claim", {"address": self.address, "password": "lab-password-1"})
        self.assertEqual(status, 400, body)
        self.assertIn("does not use a shared password", body)

    def test_send_lock_timeout_is_busy(self):
        self.assertTrue(self.app._send_lock.acquire(timeout=1))
        try:
            status, body, _hdrs = self.post("/api/claim", {"address": self.address, "password": "lab-password-1"})
            self.assertEqual(status, 429, body)
            self.assertIn("busy", body)
        finally:
            self.app._send_lock.release()

    def test_claim_cli_pays(self):
        argv = sys.argv
        stdout = sys.stdout
        sys.argv = ["claim.py", "--faucet", self.url, "--password", "lab-password-1", "--amount", "0.02", self.other]
        sys.stdout = io.StringIO()
        try:
            claim.main()
            printed = sys.stdout.getvalue()
        finally:
            sys.argv = argv
            sys.stdout = stdout
        self.assertIn(TXID, printed)
        self.assertIn("0.02000000", printed)

    def test_two_faucets_keep_their_own_server(self):
        other = faucet.Faucet(
            self.config(FAUCET_DB=str(Path(self.tmp.name) / "other.sqlite"), FAUCET_PASSWORD="")
        )
        http2 = ReuseServer(("127.0.0.1", 0), faucet.Handler, other)
        threading.Thread(target=http2.serve_forever, daemon=True).start()
        try:
            status, body, _hdrs = self.open(
                urllib.request.Request(f"http://127.0.0.1:{http2.server_address[1]}/api/status")
            )
            self.assertEqual(status, 200, body)
            self.assertFalse(json.loads(body)["password_enabled"])
            status, body, _hdrs = self.open(urllib.request.Request(self.url + "/api/status"))
            self.assertTrue(json.loads(body)["password_enabled"])
        finally:
            http2.shutdown()
            http2.server_close()
            other.close()

    def test_claim_cli_reads_password_from_the_environment(self):
        saved = os.environ.get("FAUCET_PASSWORD")
        os.environ["FAUCET_PASSWORD"] = "lab-password-1"
        argv = sys.argv
        stdout = sys.stdout
        sys.argv = ["claim.py", "--faucet", self.url, "--amount", "0.02", self.address]
        sys.stdout = io.StringIO()
        try:
            claim.main()
            printed = sys.stdout.getvalue()
        finally:
            sys.argv = argv
            sys.stdout = stdout
            if saved is None:
                os.environ.pop("FAUCET_PASSWORD", None)
            else:
                os.environ["FAUCET_PASSWORD"] = saved
        self.assertIn(TXID, printed)

    def test_claim_rejects_a_non_http_faucet_and_odd_json(self):
        argv = sys.argv
        stdout = sys.stdout
        sys.argv = ["claim.py", "--faucet", "file:///etc/passwd", "tbtq1example"]
        sys.stdout = io.StringIO()
        try:
            with self.assertRaises(SystemExit) as caught:
                claim.main()
            self.assertIn("http", str(caught.exception).lower())
        finally:
            sys.argv = argv
            sys.stdout = stdout
        server = ReuseServer(("127.0.0.1", 0), OddJson)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            for extra in ([], ["--password", "lab-password-1"]):
                sys.argv = ["claim.py", "--faucet", base, *extra, "tbtq1example"]
                sys.stdout = io.StringIO()
                try:
                    with self.assertRaises(SystemExit):
                        claim.main()
                    self.assertIn("unexpected", sys.stdout.getvalue())
                finally:
                    sys.argv = argv
                    sys.stdout = stdout
        finally:
            server.shutdown()
            server.server_close()


class FaucetUnitTests(unittest.TestCase):
    def test_env_file_unwraps_one_pair_of_quotes(self):
        keys = ["FAUCET_PASSWORD", "BTQ_RPC_PASSWORD", "FAUCET_SECRET", "BTQ_WALLET_PASSPHRASE"]
        saved = {key: os.environ.get(key) for key in keys}
        for key in keys:
            os.environ.pop(key, None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ".env"
                path.write_text(
                    "FAUCET_PASSWORD=\"pass'\"\n"
                    "BTQ_RPC_PASSWORD=abc'\n"
                    "FAUCET_SECRET=\" spaced \"\n"
                    "BTQ_WALLET_PASSPHRASE='pass\"'\n",
                    encoding="utf-8",
                )
                faucet.load_env_file(path)
                self.assertEqual(os.environ["FAUCET_PASSWORD"], "pass'")
                self.assertEqual(os.environ["BTQ_RPC_PASSWORD"], "abc'")
                self.assertEqual(os.environ["FAUCET_SECRET"], " spaced ")
                self.assertEqual(os.environ["BTQ_WALLET_PASSPHRASE"], 'pass"')
                os.environ["FAUCET_PASSWORD"] = "from-process"
                path.write_text('FAUCET_PASSWORD="from-file"\n', encoding="utf-8")
                faucet.load_env_file(path)
                self.assertEqual(os.environ["FAUCET_PASSWORD"], "from-process")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_amounts_reject_non_finite_values(self):
        for raw in ("1e25", "NaN", "Infinity", "-Infinity"):
            with self.assertRaises(faucet.ClaimError) as caught:
                faucet.parse_amount(raw, Decimal("0.1"), Decimal("0.001"), Decimal("0.1"))
            self.assertEqual(caught.exception.status, 400)
        with self.assertRaises(SystemExit):
            faucet._amount({"FAUCET_AMOUNT": "1e25"}, "FAUCET_AMOUNT", "0.1")

    def test_client_network_buckets(self):
        left = faucet.client_network("2001:db8:1:2::1")
        right = faucet.client_network("2001:db8:1:2:ffff::abcd")
        other = faucet.client_network("2001:db8:1:3::1")
        self.assertEqual(left, right)
        self.assertNotEqual(left, other)
        self.assertEqual(faucet.client_network("192.0.2.10"), "192.0.2.10")
        self.assertEqual(faucet.client_network("::ffff:192.0.2.10"), "192.0.2.10")
        self.assertEqual(faucet.request_ip("8.8.8.8", "203.0.113.5", True), "8.8.8.8")
        self.assertEqual(faucet.request_ip("127.0.0.1", "not-an-ip", True), "127.0.0.1")
        self.assertEqual(faucet.request_ip("127.0.0.1", "", True), "127.0.0.1")
        self.assertEqual(faucet.request_ip("", None, False), "unknown")

    def test_explorer_must_be_an_origin(self):
        base = {
            "FAUCET_SECRET": "s" * 32,
            "BTQ_RPC_USER": "faucet",
            "BTQ_RPC_PASSWORD": "faucet-test-password",
        }
        with self.assertRaises(SystemExit) as caught:
            faucet.parse_config({**base, "FAUCET_EXPLORER": "https://explorer.example/path?a=1"})
        self.assertIn("origin", str(caught.exception))
        config = faucet.parse_config({**base, "FAUCET_EXPLORER": "https://explorer.example"})
        self.assertEqual(config.explorer, "https://explorer.example")

    def test_claim_exchange_reports_a_timeout(self):
        original = urllib.request.urlopen

        def boom(*_args, **_kwargs):
            raise TimeoutError("timed out")

        urllib.request.urlopen = boom
        try:
            with self.assertRaises(SystemExit) as caught:
                claim.exchange("http://127.0.0.1:9/health", "GET")
            self.assertIn("did not respond", str(caught.exception))
        finally:
            urllib.request.urlopen = original

    def test_wait_text_keeps_short_cooldowns(self):
        self.assertEqual(faucet.human_wait(300), "5 minutes")
        self.assertEqual(faucet.human_wait(60), "1 minute")
        self.assertEqual(faucet.human_wait(3600), "1 hour")

    def test_limit_queries_use_indexes(self):
        db = sqlite3.connect(":memory:")
        db.executescript(faucet.SCHEMA)
        queries = [
            "SELECT COUNT(*) FROM claims WHERE created_at > 100",
            "DELETE FROM claims WHERE created_at < 100",
            "DELETE FROM used_challenges WHERE used_at < 100",
            "SELECT COUNT(*) FROM auth_failures WHERE ip_hash = 'a' AND failed_at > 100",
            "DELETE FROM auth_failures WHERE failed_at < 100",
        ]
        try:
            for sql in queries:
                plan = " ".join(str(item) for row in db.execute("EXPLAIN QUERY PLAN " + sql) for item in row)
                self.assertIn("INDEX", plan, plan)
                self.assertNotIn("SCAN", plan, plan)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
