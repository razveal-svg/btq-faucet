#!/usr/bin/env python3
"""BTQ testnet faucet.

Miners request a small drip from a page or from claim.py. The process talks to
a local btqd wallet over RPC. It refuses mainnet, checks the node chain before
every payment, and keeps RPC credentials in the server environment.

Run: py -3 faucet.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

import bech32

ROOT = Path(__file__).resolve().parent
SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    amount TEXT NOT NULL,
    txid TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS claims_address ON claims(address, created_at);
CREATE INDEX IF NOT EXISTS claims_ip ON claims(ip_hash, created_at);
CREATE INDEX IF NOT EXISTS claims_created ON claims(created_at);
CREATE TABLE IF NOT EXISTS used_challenges (
    id TEXT PRIMARY KEY,
    used_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS used_challenges_used_at ON used_challenges(used_at);
CREATE TABLE IF NOT EXISTS auth_failures (
    ip_hash TEXT NOT NULL,
    failed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_failures_ip ON auth_failures(ip_hash, failed_at);
CREATE INDEX IF NOT EXISTS auth_failures_failed_at ON auth_failures(failed_at);
"""
TOKEN_RE = re.compile(r"^(\d{1,12})\.(\d{1,3})\.([0-9a-f]{32})\.([0-9a-f]{64})$")
TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
REASONS = {
    "offline": "The faucet cannot reach the testnet node.",
    "auth": "The faucet cannot reach the testnet node.",
    "chain": "The faucet is not connected to the test network it expects.",
    "funds": "The faucet wallet cannot cover this drip and the fee.",
    "locked": "The faucet wallet is locked.",
    "wallet": "The faucet wallet is not loaded on the node.",
    "address": "That address cannot receive a testnet payment.",
    "rejected": "The node did not accept the payment.",
}
STATUS_FOR = {
    "offline": 503,
    "auth": 503,
    "chain": 503,
    "locked": 503,
    "wallet": 503,
    "funds": 503,
    "address": 400,
    "rejected": 502,
}
RPC_METHODS = {
    "getblockchaininfo",
    "getbalances",
    "validateaddress",
    "sendtoaddress",
    "walletpassphrase",
    "walletlock",
}


class ClaimError(Exception):
    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry_after = max(1, int(retry_after)) if retry_after else None


class RpcProblem(Exception):
    def __init__(self, reason: str, indeterminate: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.indeterminate = indeterminate


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Config:
    bind: str
    port: int
    chain: str
    hrp: str
    rpc_url: str
    rpc_user: str
    rpc_password: str
    rpc_cookie: str
    wallet: str
    passphrase: str
    secret: bytes
    amount: Decimal
    minimum: Decimal
    maximum: Decimal
    reserve: Decimal
    address_cooldown: int
    ip_limit: int
    ip_window: int
    global_hourly: int
    pow_bits: int
    password: str
    trust_proxy: bool
    explorer: str
    db_path: str
    rpc_timeout: float
    auth_fail_limit: int
    challenge_ttl: int


def format_amount(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.00000001')):.8f}"


def human_wait(seconds: int) -> str:
    seconds = max(1, int(seconds))
    if seconds >= 3600:
        hours = max(1, round(seconds / 3600))
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    minutes = max(1, round(seconds / 60))
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def client_network(raw: str) -> str:
    """Bucket an address so one IPv6 customer cannot mint a new limit per host."""
    text = raw.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    network = ipaddress.IPv6Network((ip, 64), strict=False)
    return f"{network.network_address}/64"


def _loopback(raw: str) -> bool:
    text = raw.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_loopback)


def request_ip(peer: str, header: str | None, trust_proxy: bool) -> str:
    """Use X-Real-IP only from a loopback proxy. Never return an empty key."""
    peer_net = client_network(peer)
    if trust_proxy and _loopback(peer) and header:
        candidate = header.split(",")[0].strip()
        if 0 < len(candidate) <= 64 and "\r" not in candidate and "\n" not in candidate:
            forwarded = client_network(candidate)
            if forwarded:
                return forwarded
    return peer_net or "unknown"


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        count += 8 - byte.bit_length()
        break
    return count


def load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if re.fullmatch(r"(FAUCET|BTQ)_[A-Z0-9_]+", key) is None:
            continue
        if key in os.environ:
            continue
        cleaned = value.strip()
        if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in "\"'":
            cleaned = cleaned[1:-1]
        os.environ[key] = cleaned


def _integer(env: dict[str, str], key: str, default: int, low: int, high: int) -> int:
    raw = env.get(key, str(default)).strip()
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{key} must be an integer.") from None
    if value < low or value > high:
        raise SystemExit(f"{key} must be between {low} and {high}.")
    return value


def _amount(env: dict[str, str], key: str, default: str) -> Decimal:
    raw = env.get(key, default).strip()
    try:
        value = Decimal(raw)
    except InvalidOperation:
        raise SystemExit(f"{key} must be a coin amount.") from None
    if not value.is_finite():
        raise SystemExit(f"{key} must be a coin amount.")
    try:
        snapped = value.quantize(Decimal("0.00000001"))
    except InvalidOperation:
        raise SystemExit(f"{key} must be a coin amount.") from None
    if value <= 0 or value != snapped:
        raise SystemExit(f"{key} must be a positive amount with at most 8 decimals.")
    return value


def parse_config(env: dict[str, str]) -> Config:
    chain = env.get("FAUCET_CHAIN", "test").strip().lower()
    if chain == "main":
        raise SystemExit("Refusing to run the faucet on mainnet.")
    if chain not in ("test", "signet", "regtest"):
        raise SystemExit("FAUCET_CHAIN must be test, signet, or regtest.")
    default_hrp = {"test": "tbtq", "signet": "qtb", "regtest": "qcrt"}[chain]
    hrp = env.get("FAUCET_HRP", default_hrp).strip().lower()
    if hrp in ("qbtc", "dbtc") or not re.fullmatch(r"[a-z]{2,8}", hrp):
        raise SystemExit("FAUCET_HRP must be the test network prefix, such as tbtq.")

    rpc_url = env.get("BTQ_RPC_URL", "http://127.0.0.1:18332").strip()
    parsed = urlparse(rpc_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SystemExit("BTQ_RPC_URL must be an http or https URL.")
    if parsed.username or parsed.password:
        raise SystemExit("Put RPC credentials in BTQ_RPC_USER and BTQ_RPC_PASSWORD, not in the URL.")
    rpc_url = rpc_url.rstrip("/")

    rpc_cookie = env.get("BTQ_RPC_COOKIE", "").strip()
    rpc_user = env.get("BTQ_RPC_USER", "").strip()
    rpc_password = env.get("BTQ_RPC_PASSWORD", "")
    if not rpc_cookie and not (rpc_user and rpc_password):
        raise SystemExit("Set BTQ_RPC_COOKIE, or both BTQ_RPC_USER and BTQ_RPC_PASSWORD.")

    wallet = env.get("BTQ_WALLET", "faucet").strip()
    if wallet and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", wallet) is None:
        raise SystemExit("BTQ_WALLET must be 1-64 letters, numbers, underscores, or hyphens.")

    secret = env.get("FAUCET_SECRET", "").strip()
    if len(secret) < 32:
        raise SystemExit("FAUCET_SECRET must be at least 32 characters.")

    amount = _amount(env, "FAUCET_AMOUNT", "0.1")
    minimum = _amount(env, "FAUCET_MIN", "0.001")
    maximum = _amount(env, "FAUCET_MAX", "0.1")
    reserve = _amount(env, "FAUCET_RESERVE", "0.05")
    if minimum > amount or amount > maximum:
        raise SystemExit("FAUCET_MIN, FAUCET_AMOUNT, and FAUCET_MAX are out of order.")

    password = env.get("FAUCET_PASSWORD", "")
    if password and len(password) < 12:
        raise SystemExit("FAUCET_PASSWORD must be at least 12 characters, or left empty.")

    explorer = env.get("FAUCET_EXPLORER", "").strip().rstrip("/")
    if explorer:
        explorer_parts = urlparse(explorer)
        origin = (
            explorer_parts.scheme == "https"
            and explorer_parts.hostname
            and not explorer_parts.username
            and not explorer_parts.password
            and explorer_parts.path in ("", "/")
            and not explorer_parts.query
            and not explorer_parts.fragment
        )
        if not origin:
            raise SystemExit("FAUCET_EXPLORER must be an https origin with no path or query.")

    db_raw = env.get("FAUCET_DB", "faucet.sqlite").strip() or "faucet.sqlite"
    db_path = Path(db_raw)
    if not db_path.is_absolute():
        db_path = ROOT / db_path

    trust = env.get("FAUCET_TRUST_PROXY", "0").strip().lower() in ("1", "true", "yes")
    return Config(
        bind=env.get("FAUCET_BIND", "127.0.0.1").strip() or "127.0.0.1",
        port=_integer(env, "FAUCET_PORT", 8787, 1, 65535),
        chain=chain,
        hrp=hrp,
        rpc_url=rpc_url,
        rpc_user=rpc_user,
        rpc_password=rpc_password,
        rpc_cookie=rpc_cookie,
        wallet=wallet,
        passphrase=env.get("BTQ_WALLET_PASSPHRASE", ""),
        secret=secret.encode("utf-8"),
        amount=amount,
        minimum=minimum,
        maximum=maximum,
        reserve=reserve,
        address_cooldown=_integer(env, "FAUCET_ADDRESS_COOLDOWN", 28800, 60, 864000),
        ip_limit=_integer(env, "FAUCET_IP_LIMIT", 20, 1, 10000),
        ip_window=_integer(env, "FAUCET_IP_WINDOW", 86400, 60, 864000),
        global_hourly=_integer(env, "FAUCET_GLOBAL_HOURLY", 120, 1, 100000),
        pow_bits=_integer(env, "FAUCET_POW_BITS", 16, 12, 20),
        password=password,
        trust_proxy=trust,
        explorer=explorer,
        db_path=str(db_path),
        rpc_timeout=20.0,
        auth_fail_limit=8,
        challenge_ttl=300,
    )


def parse_amount(raw: str, default: Decimal, low: Decimal, high: Decimal) -> Decimal:
    text = raw.strip()
    if text == "":
        value = default
    else:
        try:
            value = Decimal(text)
        except InvalidOperation:
            raise ClaimError(400, "Amount must be a number of BTQ, such as 0.1.") from None
    if not value.is_finite():
        raise ClaimError(400, "Amount must be a number of BTQ, such as 0.1.")
    try:
        snapped = value.quantize(Decimal("0.00000001"))
    except InvalidOperation:
        raise ClaimError(400, "Amount must be a number of BTQ, such as 0.1.") from None
    if value != snapped:
        raise ClaimError(400, "Amount can use at most 8 decimal places.")
    if value < low or value > high:
        raise ClaimError(
            400,
            f"Amount must be between {format_amount(low)} and {format_amount(high)} BTQ.",
        )
    return value


class Rpc:
    def __init__(self, config: Config):
        self.config = config
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def _credentials(self) -> tuple[str, str]:
        if self.config.rpc_cookie:
            try:
                text = Path(self.config.rpc_cookie).read_text(encoding="utf-8").strip()
            except OSError as exc:
                logging.warning("rpc cookie unreadable: %s", type(exc).__name__)
                raise RpcProblem("offline") from None
            user, separator, password = text.partition(":")
            if not separator or not user or not password:
                raise RpcProblem("auth")
            return user, password
        return self.config.rpc_user, self.config.rpc_password

    def _transport_failed(self, method: str, exc: BaseException) -> None:
        reason = getattr(exc, "reason", "")
        if isinstance(reason, BaseException):
            detail = type(reason).__name__
        else:
            detail = str(reason).replace("\r", " ").replace("\n", " ")[:120]
        logging.warning("rpc %s transport failed: %s (%s)", method, type(exc).__name__, detail)
        raise RpcProblem("offline", method == "sendtoaddress")

    def call(self, method: str, params: list, wallet: bool = False):
        if method not in RPC_METHODS:
            raise RpcProblem("rejected")
        user, password = self._credentials()
        url = self.config.rpc_url
        if wallet and self.config.wallet:
            url += "/wallet/" + quote(self.config.wallet, safe="")
        body = json.dumps({"jsonrpc": "1.0", "id": "faucet", "method": method, "params": params}).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        request.add_header("Authorization", "Basic " + token)
        try:
            with self._opener.open(request, timeout=self.config.rpc_timeout) as response:
                raw = response.read(1_000_000)
                status = response.status
        except urllib.error.HTTPError as error:
            try:
                raw = error.read(1_000_000)
            finally:
                error.close()
            if error.code == 401:
                raise RpcProblem("auth") from None
            status = error.code
        except Exception as exc:
            self._transport_failed(method, exc)
        try:
            payload = json.loads(raw.decode("utf-8"), parse_float=Decimal)
        except (UnicodeDecodeError, json.JSONDecodeError):
            unknown = method == "sendtoaddress"
            raise RpcProblem("offline" if status != 200 else "rejected", unknown) from None
        error = payload.get("error") if isinstance(payload, dict) else None
        if error:
            code = error.get("code") if isinstance(error, dict) else None
            logging.warning("rpc %s refused code %s", method, code)
            if code == -13:
                raise RpcProblem("locked")
            if code == -6:
                raise RpcProblem("funds")
            if code == -5:
                raise RpcProblem("address")
            if code == -18:
                raise RpcProblem("wallet")
            raise RpcProblem("rejected")
        if not isinstance(payload, dict) or "result" not in payload:
            raise RpcProblem("rejected")
        return payload["result"]


class Faucet:
    def __init__(self, config: Config):
        if config.chain == "main" or config.hrp in ("qbtc", "dbtc"):
            raise SystemExit("Refusing to run the faucet on mainnet.")
        self.config = config
        self.rpc = Rpc(config)
        self.slots = threading.BoundedSemaphore(32)
        self._db_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._last_prune = 0
        self._status_lock = threading.Lock()
        self._status_cache: dict | None = None
        self._status_at = 0.0
        Path(config.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(config.db_path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=3000")
        self._db.executescript(SCHEMA)
        self._db.commit()
        self.static = {
            "/": (ROOT / "static" / "index.html").read_bytes(),
            "/app.css": (ROOT / "static" / "app.css").read_bytes(),
            "/app.js": (ROOT / "static" / "app.js").read_bytes(),
        }

    def close(self) -> None:
        with self._db_lock:
            self._db.close()

    def _password_ok(self, given: str) -> bool:
        if not self.config.password:
            return False
        expected = hmac.new(self.config.secret, self.config.password.encode("utf-8"), hashlib.sha256).digest()
        actual = hmac.new(self.config.secret, given.encode("utf-8"), hashlib.sha256).digest()
        return hmac.compare_digest(expected, actual)

    def _prune(self, now: int) -> None:
        if now - self._last_prune < 300:
            return
        self._db.execute("DELETE FROM used_challenges WHERE used_at < ?", (now - 86400,))
        self._db.execute("DELETE FROM auth_failures WHERE failed_at < ?", (now - 86400,))
        self._db.execute("DELETE FROM claims WHERE created_at < ?", (now - 30 * 86400,))
        self._db.commit()
        self._last_prune = now

    def _foreign_hrp(self, hrp: str) -> str:
        if hrp in ("qbtc", "dbtc"):
            return "That is a mainnet address. This faucet only pays the test network."
        if hrp == "tdbt" and self.config.hrp == "tbtq":
            return (
                "That tdbt address is a legacy Dilithium address and cannot receive coins. "
                "Use getnewaddress or getnewdilithiumaddress. The address starts with tbtq."
            )
        return f"That address is for a different network. This faucet pays addresses that start with {self.config.hrp}."

    def parse_address(self, raw: str) -> str:
        if not isinstance(raw, str):
            raise ClaimError(400, "Paste a testnet address.")
        text = raw.strip()
        lowered = text.lower()
        for prefix in ("btq:", "bitcoin:"):
            if lowered.startswith(prefix):
                text = text[len(prefix) :]
                text = text.split("?", 1)[0].split("#", 1)[0]
                break
        text = "".join(text.split())
        if text == "" or len(text) > 90:
            raise ClaimError(400, "Paste a testnet address.")
        try:
            hrp, encoding, data = bech32.decode(text)
        except bech32.Bech32Error as error:
            if str(error) == "checksum":
                raise ClaimError(400, "That address has a bad checksum. Copy it again.") from None
            raise ClaimError(400, "That is not a testnet address this faucet can pay.") from None
        if hrp != self.config.hrp:
            raise ClaimError(400, self._foreign_hrp(hrp))
        if not data or data[0] > 16:
            raise ClaimError(400, "That is not a testnet address this faucet can pay.")
        program = bech32.convertbits(data[1:], 5, 8, False)
        version = data[0]
        if program is None:
            raise ClaimError(400, "That is not a testnet address this faucet can pay.")
        length = len(program)
        valid = (version == 0 and encoding == "bech32" and length in (20, 32)) or (
            version in (1, 2) and encoding == "bech32m" and length == 32
        )
        if not valid:
            raise ClaimError(400, "That is not a testnet address this faucet can pay.")
        return bech32.encode(hrp, data, encoding)

    def issue_challenge(self, raw_address: str) -> dict:
        canonical = self.parse_address(raw_address)
        now = int(time.time())
        with self._db_lock:
            self._prune(now)
            try:
                # Skip the connection limit here. A shared password may still be allowed to pay.
                self._enforce_limits(canonical, "", now, "password")
            except ClaimError:
                if self._db.in_transaction:
                    self._db.rollback()
                raise
        expires = int(time.time()) + self.config.challenge_ttl
        bits = self.config.pow_bits
        ident = os.urandom(16).hex()
        signature = hmac.new(
            self.config.secret,
            f"{canonical}|{expires}|{bits}|{ident}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            "token": f"{expires}.{bits}.{ident}.{signature}",
            "bits": bits,
            "expires": expires,
            "address": canonical,
        }

    def _consume_challenge(self, canonical: str, token: str, nonce: str, now: int) -> None:
        match = TOKEN_RE.fullmatch(token.strip())
        if not match:
            raise ClaimError(400, "The work check is not valid. Submit the form again.")
        expires = int(match.group(1))
        bits = int(match.group(2))
        ident = match.group(3)
        signature = match.group(4)
        if bits != self.config.pow_bits or expires < now or expires > now + self.config.challenge_ttl + 30:
            raise ClaimError(400, "The work check expired. Submit the form again.")
        expected = hmac.new(
            self.config.secret,
            f"{canonical}|{expires}|{bits}|{ident}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise ClaimError(400, "The work check is not valid. Submit the form again.")
        if not nonce.isascii() or not nonce.isdigit() or nonce == "" or len(nonce) > 12:
            raise ClaimError(400, "The work check is not valid. Submit the form again.")
        digest = hashlib.sha256(f"{token}:{nonce}".encode("utf-8")).digest()
        if leading_zero_bits(digest) < bits:
            raise ClaimError(400, "The work check is not valid. Submit the form again.")
        with self._db_lock:
            try:
                self._db.execute("INSERT INTO used_challenges (id, used_at) VALUES (?, ?)", (ident, now))
                self._db.commit()
            except sqlite3.IntegrityError:
                self._db.rollback()
                raise ClaimError(400, "That work check was already used. Submit the form again.") from None

    def _authorize(self, canonical: str, password: str, token: str, nonce: str, ip_hash: str) -> str:
        now = int(time.time())
        if password and not self.config.password:
            raise ClaimError(400, "This faucet does not use a shared password. Leave the password empty.")
        if self.config.password and password:
            with self._db_lock:
                self._prune(now)
                try:
                    failures, oldest = self._db.execute(
                        "SELECT COUNT(*), MIN(failed_at) FROM auth_failures WHERE ip_hash = ? AND failed_at > ?",
                        (ip_hash, now - 3600),
                    ).fetchone()
                    if failures >= self.config.auth_fail_limit:
                        remaining = max(1, 3600 - (now - int(oldest)))
                        raise ClaimError(
                            429,
                            "Too many password attempts from this connection. "
                            f"Try again in {human_wait(remaining)}.",
                            remaining,
                        )
                    if not self._password_ok(password):
                        self._db.execute(
                            "INSERT INTO auth_failures (ip_hash, failed_at) VALUES (?, ?)",
                            (ip_hash, now),
                        )
                        self._db.commit()
                        raise ClaimError(401, "That faucet password was not accepted.")
                except ClaimError:
                    if self._db.in_transaction:
                        self._db.rollback()
                    raise
            return "password"
        if not token:
            raise ClaimError(400, "Submit the form in a browser, run claim.py, or pass the faucet password.")
        self._consume_challenge(canonical, token, nonce, now)
        return "pow"

    def _enforce_limits(self, address: str, ip_hash: str, now: int, mode: str) -> None:
        row = self._db.execute(
            "SELECT created_at FROM claims WHERE address = ? AND created_at > ? ORDER BY created_at DESC LIMIT 1",
            (address, now - self.config.address_cooldown),
        ).fetchone()
        if row:
            remaining = self.config.address_cooldown - (now - int(row[0]))
            raise ClaimError(
                429,
                f"This address already received coins. Try again in {human_wait(remaining)}.",
                remaining,
            )
        if mode != "password":
            count = self._db.execute(
                "SELECT COUNT(*) FROM claims WHERE ip_hash = ? AND created_at > ?",
                (ip_hash, now - self.config.ip_window),
            ).fetchone()[0]
            if count >= self.config.ip_limit:
                oldest = self._db.execute(
                    "SELECT MIN(created_at) FROM claims WHERE ip_hash = ? AND created_at > ?",
                    (ip_hash, now - self.config.ip_window),
                ).fetchone()[0]
                remaining = self.config.ip_window - (now - int(oldest))
                extra = " A faucet password skips this limit." if self.config.password else ""
                raise ClaimError(
                    429,
                    f"This connection has reached the faucet limit. Try again in {human_wait(remaining)}.{extra}",
                    remaining,
                )
        hourly = self._db.execute(
            "SELECT COUNT(*) FROM claims WHERE created_at > ?",
            (now - 3600,),
        ).fetchone()[0]
        if hourly >= self.config.global_hourly:
            oldest = self._db.execute(
                "SELECT MIN(created_at) FROM claims WHERE created_at > ?",
                (now - 3600,),
            ).fetchone()[0]
            remaining = max(1, 3600 - (now - int(oldest)))
            raise ClaimError(
                429,
                f"The faucet has handed out its coins for this hour. Try again in {human_wait(remaining)}.",
                remaining,
            )

    def _drop(self, row_id: int) -> None:
        with self._db_lock:
            self._db.execute("DELETE FROM claims WHERE id = ? AND txid IS NULL", (row_id,))
            self._db.commit()

    def _pay(self, address: str, amount: Decimal) -> str:
        info = self.rpc.call("getblockchaininfo", [])
        if not isinstance(info, dict) or info.get("chain") != self.config.chain:
            raise RpcProblem("chain")
        checked = self.rpc.call("validateaddress", [address])
        if not isinstance(checked, dict) or checked.get("isvalid") is not True:
            raise RpcProblem("address")
        echoed = checked.get("address")
        if isinstance(echoed, str) and echoed.lower() != address.lower():
            raise RpcProblem("address")
        balances = self.rpc.call("getbalances", [], wallet=True)
        try:
            trusted = Decimal(str(balances["mine"]["trusted"]))
        except (AttributeError, KeyError, TypeError, InvalidOperation):
            raise RpcProblem("rejected") from None
        if trusted < amount + self.config.reserve:
            raise RpcProblem("funds")
        locked = False
        if self.config.passphrase:
            self.rpc.call("walletpassphrase", [self.config.passphrase, 60], wallet=True)
            locked = True
        try:
            txid = self.rpc.call("sendtoaddress", [address, format_amount(amount)], wallet=True)
        finally:
            if locked:
                try:
                    self.rpc.call("walletlock", [], wallet=True)
                except RpcProblem:
                    logging.warning("wallet lock after payment failed")
        if not isinstance(txid, str) or TXID_RE.fullmatch(txid) is None:
            raise RpcProblem("rejected")
        return txid.lower()

    def claim(self, raw_address: str, raw_amount: str, password: str, token: str, nonce: str, ip: str) -> dict:
        canonical = self.parse_address(raw_address)
        amount = parse_amount(raw_amount, self.config.amount, self.config.minimum, self.config.maximum)
        ip_hash = hmac.new(self.config.secret, ip.encode("utf-8"), hashlib.sha256).hexdigest()
        mode = self._authorize(canonical, password, token, nonce, ip_hash)
        if not self._send_lock.acquire(timeout=5):
            raise ClaimError(429, "The faucet is busy. Try again in a moment.", 2)
        try:
            now = int(time.time())
            with self._db_lock:
                self._prune(now)
                try:
                    self._enforce_limits(canonical, ip_hash, now, mode)
                except ClaimError:
                    if self._db.in_transaction:
                        self._db.rollback()
                    raise
                cursor = self._db.execute(
                    "INSERT INTO claims (address, ip_hash, amount, txid, created_at) VALUES (?, ?, ?, NULL, ?)",
                    (canonical, ip_hash, format_amount(amount), now),
                )
                row_id = int(cursor.lastrowid)
                self._db.commit()
            try:
                txid = self._pay(canonical, amount)
            except RpcProblem as problem:
                if problem.indeterminate:
                    logging.error(
                        "payment outcome unknown row=%s address=%s amount=%s reason=%s",
                        row_id,
                        canonical,
                        format_amount(amount),
                        problem.reason,
                    )
                    self._invalidate_status()
                    raise ClaimError(
                        503,
                        "The node did not confirm whether the coins were sent. "
                        "This address is on hold until the cooldown ends. Check the wallet before requesting again.",
                    ) from None
                self._drop(row_id)
                logging.warning("payment refused: %s", problem.reason)
                raise ClaimError(
                    STATUS_FOR.get(problem.reason, 502),
                    REASONS.get(problem.reason, REASONS["rejected"]),
                ) from None
            except Exception:
                self._drop(row_id)
                logging.exception("payment failed")
                raise ClaimError(500, "The faucet could not complete that request.") from None
            with self._db_lock:
                self._db.execute("UPDATE claims SET txid = ? WHERE id = ?", (txid, row_id))
                self._db.commit()
            self._invalidate_status()
        finally:
            self._send_lock.release()
        logging.info("sent %s to %s tx %s", format_amount(amount), canonical, txid)
        return {"txid": txid, "amount": format_amount(amount), "address": canonical}

    def _invalidate_status(self) -> None:
        with self._status_lock:
            self._status_cache = None

    def status(self) -> dict:
        now = time.monotonic()
        with self._status_lock:
            if self._status_cache is not None and now - self._status_at < 10:
                return dict(self._status_cache)
        payload = self._status_live()
        with self._status_lock:
            self._status_cache = dict(payload)
            self._status_at = time.monotonic()
        return payload

    def _status_live(self) -> dict:
        payload = {
            "network": self.config.chain,
            "hrp": self.config.hrp,
            "drip": format_amount(self.config.amount),
            "min": format_amount(self.config.minimum),
            "max": format_amount(self.config.maximum),
            "reserve": format_amount(self.config.reserve),
            "address_cooldown_seconds": self.config.address_cooldown,
            "pow_bits": self.config.pow_bits,
            "password_enabled": bool(self.config.password),
            "online": False,
            "balance": None,
            "explorer": self.config.explorer,
        }
        try:
            info = self.rpc.call("getblockchaininfo", [])
            if not isinstance(info, dict) or info.get("chain") != self.config.chain:
                payload["detail"] = REASONS["chain"]
                return payload
            balances = self.rpc.call("getbalances", [], wallet=True)
            trusted = Decimal(str(balances["mine"]["trusted"]))
        except RpcProblem as problem:
            logging.warning("status: %s", problem.reason)
            payload["detail"] = REASONS["offline"] if problem.reason in ("offline", "auth", "rejected") else REASONS[problem.reason]
            return payload
        except (AttributeError, KeyError, TypeError, InvalidOperation):
            logging.warning("status balance unreadable")
            payload["detail"] = REASONS["offline"]
            return payload
        payload["online"] = True
        payload["balance"] = format_amount(trusted)
        if trusted < self.config.amount + self.config.reserve:
            payload["detail"] = REASONS["funds"]
        return payload


def _text(value, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ClaimError(400, "The request fields are not text.")
    if len(value) > limit:
        raise ClaimError(400, "The request is too long.")
    return value


class Handler(BaseHTTPRequestHandler):
    timeout = 20
    protocol_version = "HTTP/1.1"
    server_version = "btq-faucet"
    sys_version = ""

    def version_string(self) -> str:
        return "btq-faucet"

    def log_message(self, fmt: str, *args) -> None:
        if not args:
            logging.info("http")
            return
        line = str(args[0]).split("?", 1)[0]
        status = args[1] if len(args) > 1 else ""
        logging.info("%s %s", line, status)

    def _app(self) -> Faucet:
        app = getattr(self.server, "app", None)
        if not isinstance(app, Faucet):
            raise ClaimError(500, "The faucet could not complete that request.")
        return app

    def _wants_json(self) -> bool:
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            return True
        ctype = self.headers.get("Content-Type", "")
        accept = self.headers.get("Accept", "")
        return "application/json" in ctype or "application/json" in accept

    def _send(self, status: int, content_type: str, body: bytes, extra: list[tuple[str, str]] | None = None) -> None:
        outbound = b"" if getattr(self, "_head", False) else body
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(outbound)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
            for key, value in extra or []:
                self.send_header(key, value)
            self.end_headers()
            if outbound:
                self.wfile.write(outbound)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _plain(self, status: int, message: str, extra: list[tuple[str, str]] | None = None) -> None:
        self._send(status, "text/plain; charset=utf-8", message.encode("utf-8"), extra)

    def _json(self, status: int, payload: dict, extra: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body, extra)

    def _fail(self, error: ClaimError) -> None:
        extra = [("Retry-After", str(error.retry_after))] if error.retry_after else None
        if self._wants_json():
            payload = {"error": error.message}
            if error.retry_after:
                payload["retry_after"] = error.retry_after
            self._json(error.status, payload, extra)
        else:
            self._plain(error.status, error.message, extra)

    def _client_ip(self) -> str:
        app = self._app()
        peer = self.client_address[0] if self.client_address else ""
        return request_ip(peer, self.headers.get("X-Real-IP"), app.config.trust_proxy)

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None or origin == "":
            return True
        if origin == "null":
            return False
        host = self.headers.get("Host", "")
        if not host or "\r" in host or "\n" in host:
            return False
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https") or parsed.username or not parsed.netloc:
            return False
        return parsed.netloc.lower() == host.lower()

    def _guard(self) -> bool:
        app = self._app()
        if not app.slots.acquire(blocking=False):
            self._fail(ClaimError(429, "The faucet is busy. Try again in a moment.", 2))
            self._holding = False
            self._held_app = None
            return False
        self._holding = True
        self._held_app = app
        return True

    def _release(self) -> None:
        app = getattr(self, "_held_app", None)
        if getattr(self, "_holding", False) and app is not None:
            app.slots.release()
        self._holding = False
        self._held_app = None

    def _needs_slot(self, path: str) -> bool:
        if path in ("/", "/app.css", "/app.js", "/health"):
            return False
        return path in ("/claim", "/api/claim", "/api/status", "/api/challenge")

    def send_error(self, code, message=None, explain=None) -> None:
        try:
            self._fail(ClaimError(int(code), "The request was not accepted."))
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_HEAD(self) -> None:
        self._head = True
        self._dispatch()

    def do_GET(self) -> None:
        self._head = False
        self._dispatch()

    def do_POST(self) -> None:
        self._head = False
        self._dispatch()

    def _dispatch(self) -> None:
        self._holding = False
        self._raw = b""
        try:
            if len(self.path) > 1024:
                self._fail(ClaimError(414, "The request is too long."))
                return
            path = urlparse(self.path).path
            if self.command == "POST" and path in ("/claim", "/api/claim"):
                self._read_body()
            if self._needs_slot(path) and not self._guard():
                return
            if self.command == "POST":
                self._post()
            else:
                self._get()
        except ClaimError as error:
            self._fail(error)
        except Exception:
            logging.exception("request failed")
            self._fail(ClaimError(500, "The faucet could not complete that request."))
        finally:
            self._release()

    def _read_body(self) -> None:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.isascii() or not raw_length.isdigit():
            raise ClaimError(400, "The request is missing its body.")
        length = int(raw_length)
        if length > 4096:
            raise ClaimError(413, "The request is too long.")
        self.connection.settimeout(5)
        started = time.monotonic()
        try:
            raw = self.rfile.read(length)
        except TimeoutError:
            raise ClaimError(400, "The request body did not arrive in time.") from None
        if len(raw) != length or time.monotonic() - started > 5:
            raise ClaimError(400, "The request body did not arrive in time.")
        self._raw = raw

    def _get(self) -> None:
        path = urlparse(self.path).path
        app = self._app()
        if path in app.static:
            kind = {
                "/": "text/html; charset=utf-8",
                "/app.css": "text/css; charset=utf-8",
                "/app.js": "text/javascript; charset=utf-8",
            }[path]
            self._send(200, kind, app.static[path])
            return
        if path == "/health":
            self._plain(200, "ok")
            return
        if path == "/api/status":
            self._json(200, app.status())
            return
        if path == "/api/challenge":
            try:
                query = parse_qs(urlparse(self.path).query, keep_blank_values=True, max_num_fields=5)
            except ValueError:
                raise ClaimError(400, "The request has too many fields.") from None
            address = query.get("address", [""])[0]
            self._json(200, app.issue_challenge(address))
            return
        self._fail(ClaimError(404, "Not found."))

    def _post(self) -> None:
        path = urlparse(self.path).path
        if path not in ("/claim", "/api/claim"):
            self._fail(ClaimError(404, "Not found."))
            return
        if not self._origin_allowed():
            raise ClaimError(403, "Open the faucet page and submit the form from there.")
        fields = self._fields(self._raw)
        result = self._app().claim(
            _text(fields.get("address"), 200),
            _text(fields.get("amount"), 32),
            _text(fields.get("password"), 200),
            _text(fields.get("token"), 200),
            _text(fields.get("nonce"), 16),
            self._client_ip(),
        )
        if self._wants_json():
            self._json(200, result)
        else:
            self._plain(200, f"Sent {result['amount']} BTQ to {result['address']}. Transaction {result['txid']}")

    def _fields(self, raw: bytes) -> dict:
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ClaimError(400, "The request is not valid JSON.") from None
            if not isinstance(data, dict):
                raise ClaimError(400, "The request is not valid JSON.")
            return data
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ClaimError(400, "The request is not valid text.") from None
        try:
            parsed = parse_qs(text, keep_blank_values=True, max_num_fields=12)
        except ValueError:
            raise ClaimError(400, "The request has too many fields.") from None
        return {key: values[0] if values else "" for key, values in parsed.items()}


def main() -> None:
    load_env_file(ROOT / ".env")
    config = parse_config(os.environ)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = Faucet(config)
    if config.bind not in ("127.0.0.1", "::1", "localhost"):
        logging.warning("faucet is bound to %s; terminate TLS in front of it", config.bind)
    server = ThreadingHTTPServer((config.bind, config.port), Handler)
    server.app = app
    server.daemon_threads = True
    logging.info("BTQ faucet on http://%s:%s paying %s on %s", config.bind, config.port, config.hrp, config.chain)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("stopping")
    finally:
        server.server_close()
        app.close()


if __name__ == "__main__":
    main()
