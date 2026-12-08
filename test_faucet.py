"""Tests for the BTQ testnet faucet. No node required."""

from __future__ import annotations

import base64
import json
import tempfile
import threading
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
            self._send(200, {"result": TXID, "error": None, "id": "faucet"})
            return
        if method in ("walletpassphrase", "walletlock"):
            self.server.wallet_calls.append(method)
            self._send(200, {"result": None, "error": None, "id": "faucet"})
            return
        self._send(200, {"result": None, "error": {"code": -32601, "message": "method"}, "id": "faucet"})


def witness(hrp: str, version: int, size: int, fill: int = 1) -> str:
    return bech32.encode_witness(hrp, version, bytes([fill]) * size)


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
        faucet.APP = self.app
        self.http = ReuseServer(("127.0.0.1", 0), faucet.Handler)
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
        faucet.APP = None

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
        again, text, _hdrs = self.claim_pow(self.address)
        self.assertEqual(again, 429, text)
        self.assertIn("already received", text)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_replayed_work_is_rejected(self):
        token, nonce = self.prove(self.address)
        first, _body, _hdrs = self.post("/api/claim", {"address": self.address, "token": token, "nonce": nonce})
        self.assertEqual(first, 200)
        second, body, _hdrs = self.post("/api/claim", {"address": self.other, "token": token, "nonce": nonce})
        self.assertEqual(second, 400, body)
        self.assertEqual(len(self.rpc.sent), 1)

    def test_password_skips_connection_limit(self):
        self.app.close()
        self.http.shutdown()
        self.http.server_close()
        self.app = faucet.Faucet(self.config(FAUCET_IP_LIMIT="1"))
        faucet.APP = self.app
        self.http = ReuseServer(("127.0.0.1", 0), faucet.Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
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
        self.rpc.mode = "auth-break"
        # Force a 401 from the node by changing the expected password check: send a claim
        # after pointing the app at a user the fake rejects.
        self.app.close()
        self.http.shutdown()
        self.http.server_close()
        self.app = faucet.Faucet(self.config(BTQ_RPC_PASSWORD="wrong-password-value"))
        faucet.APP = self.app
        self.http = ReuseServer(("127.0.0.1", 0), faucet.Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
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
        self.assertNotIn("rpc", json.dumps(payload).lower())


if __name__ == "__main__":
    unittest.main()
