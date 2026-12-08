#!/usr/bin/env python3
"""Request coins from the BTQ testnet faucet.

Example:
  py -3 claim.py tbtq1...
  py -3 claim.py --faucet http://127.0.0.1:8787 --amount 0.05 tbtq1...
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        count += 8 - byte.bit_length()
        break
    return count


def solve(token: str, bits: int) -> str:
    prefix = (token + ":").encode("utf-8")
    for nonce in range(1 << min(bits + 8, 24)):
        digest = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        if leading_zero_bits(digest) >= bits:
            return str(nonce)
    raise SystemExit("The work check did not finish.")


def faucet_base(raw: str) -> str:
    base = raw.strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SystemExit("The faucet URL must start with http:// or https://.")
    return base


def exchange(url: str, method: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, str]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            return response.status, response.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as error:
        try:
            return error.code, error.read(65536).decode("utf-8", errors="replace")
        finally:
            error.close()
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", "") or type(error).__name__
        raise SystemExit(f"The faucet did not respond: {reason}") from None


def read_json(raw: str) -> dict:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        print(raw)
        raise SystemExit(1) from None
    if not isinstance(data, dict):
        print("The faucet sent an unexpected response.")
        raise SystemExit(1)
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description="Request BTQ testnet coins from a faucet.")
    parser.add_argument("address", help="testnet address to pay (tbtq...)")
    parser.add_argument("--faucet", default="http://127.0.0.1:8787", help="faucet base URL")
    parser.add_argument("--amount", default="", help="amount of tBTQ, inside the faucet limits")
    parser.add_argument("--password", default="", help="faucet password, when the operator gave you one")
    args = parser.parse_args()
    base = faucet_base(args.faucet)
    password = args.password or os.environ.get("FAUCET_PASSWORD", "")
    token = ""
    nonce = ""
    if not password:
        status, raw = exchange(
            base + "/api/challenge?address=" + urllib.parse.quote(args.address),
            "GET",
            headers={"Accept": "application/json"},
        )
        challenge = read_json(raw)
        if status != 200:
            print(challenge.get("error", raw))
            raise SystemExit(1)
        if "token" not in challenge or "bits" not in challenge:
            print("The faucet sent an unexpected response.")
            raise SystemExit(1)
        nonce = solve(str(challenge["token"]), int(challenge["bits"]))
        token = str(challenge["token"])
    payload = json.dumps(
        {
            "address": args.address,
            "amount": args.amount,
            "password": password,
            "token": token,
            "nonce": nonce,
        }
    ).encode("utf-8")
    status, raw = exchange(
        base + "/api/claim",
        "POST",
        payload,
        {"Content-Type": "application/json", "Accept": "application/json"},
    )
    data = read_json(raw)
    if status != 200:
        print(data.get("error", raw))
        raise SystemExit(1)
    if "amount" not in data or "txid" not in data:
        print("The faucet sent an unexpected response.")
        raise SystemExit(1)
    print(f"Sent {data['amount']} BTQ")
    print(data["txid"])


if __name__ == "__main__":
    main()
