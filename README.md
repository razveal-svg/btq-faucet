# BTQ testnet faucet

A small window that pays testnet BTQ to miners. The page and `claim.py` are the public side. The wallet stays on the machine that runs `btqd`, and this process spends from it over localhost RPC.

It will not run with `FAUCET_CHAIN=main`. Before every payment it asks the node which chain it is on and stops if that chain is not the one configured here.

## What a miner does

1. Get an address from a testnet wallet:

```
btq-cli -testnet getnewaddress
btq-cli -testnet getnewdilithiumaddress
```

Both print a `tbtq` address. A `tdbt` address is a legacy Dilithium address and cannot receive coins.

2. Open the faucet page and paste the address, or from this folder:

```
py -3 claim.py tbtq1...
```

The browser (and `claim.py`) solves a short proof-of-work check so a script cannot empty the wallet in one loop. Each address then has to wait before it can ask again. A connection has its own limit. The whole faucet also stops for the hour after the configured number of payments.

## Run it

Copy `env.example` to `.env`, set the secret and the RPC login, then:

```
py -3 faucet.py
```

Generate the secret with:

```
py -3 -c "import secrets; print(secrets.token_hex(32))"
```

The page listens on `http://127.0.0.1:8787` until you put it behind TLS.

### Wallet

Use a wallet that holds only testnet coins you are willing to give away.

```
btq-cli -testnet createwallet faucet
btq-cli -testnet -rpcwallet=faucet getnewaddress
```

Send or mine coins to that address. In `btq.conf`:

```
testnet=1
server=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
wallet=faucet
```

The testnet RPC port in btq-core is **18332**. Leave RPC on localhost. Point `BTQ_RPC_COOKIE` at the cookie file (on Windows, `C:\Users\you\AppData\Roaming\BTQ\test\.cookie`) or set `BTQ_RPC_USER` and `BTQ_RPC_PASSWORD`.

`FAUCET_RESERVE` is the balance that must remain after a drip, so the wallet can still pay the fee. If a payment fails for lack of funds, raise the reserve.

An encrypted wallet needs `BTQ_WALLET_PASSPHRASE`. The faucet unlocks it for one payment and locks it again. A separate unlocked testnet wallet is the simpler setup. Do not put a mainnet wallet behind this process.

### Shared connections

Set `FAUCET_PASSWORD` (12 characters or more) when several miners share one connection. They can pass it on the form, or:

```
py -3 claim.py --password "the-shared-password" tbtq1...
```

Set `FAUCET_PASSWORD` in the environment and leave `--password` off when you do not want the password in shell history or the process list.

The password skips the connection limit. It does not skip the per-address wait or the hourly cap.

`contrib/signet/getcoins.py` can post here when that password is set. It does not solve the work check itself:

```
py -3 ..\btq-core\contrib\signet\getcoins.py -f http://127.0.0.1:8787/claim -a tbtq1... -p the-shared-password -n 0.01 -- -testnet
```

### In front of the internet

Keep `btqd` on localhost. Publish only the faucet, with TLS terminated by the proxy. Set `FAUCET_TRUST_PROXY=1` and have the proxy overwrite `X-Real-IP` and pass `Host` through:

```
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
client_header_timeout 10s;
client_body_timeout 10s;
limit_conn faucet 20;
```

`X-Real-IP` is used only when the faucet sees the proxy on a loopback address. A header from any other peer is ignored. IPv6 clients share one limit per /64.

Cap how long a request may sit in the proxy, and cap simultaneous connections, so a slow client cannot hold the faucet open. If the node connection drops while a payment is in flight, that address stays on cooldown until the wait ends. Check the wallet before asking again.

Without `FAUCET_TRUST_PROXY`, every miner is counted as the proxy and they share one connection limit.

`FAUCET_EXPLORER` is an optional `https` origin. A successful payment then links to `{origin}/tx/{txid}`.

## Limits

| Setting | Default | What it does |
| --- | --- | --- |
| `FAUCET_AMOUNT` | 0.1 | Coins the page sends |
| `FAUCET_MIN` / `FAUCET_MAX` | 0.001 / 0.1 | Range `claim.py` and getcoins.py may ask for |
| `FAUCET_RESERVE` | 0.05 | Balance that must remain for fees |
| `FAUCET_ADDRESS_COOLDOWN` | 28800 | Seconds before the same address can ask again |
| `FAUCET_IP_LIMIT` | 20 | Payments per connection per `FAUCET_IP_WINDOW` |
| `FAUCET_GLOBAL_HOURLY` | 120 | Payments per hour from the whole faucet |
| `FAUCET_POW_BITS` | 16 | Size of the work check (12–20) |

The faucet stores a keyed hash of the client connection, not the raw IP. The claim log records the payment address and the transaction id.

## Tests

```
py -3 -m unittest test_faucet.py
```

## CI and releases

GitHub Actions runs the unit tests against a local mock wallet RPC on Linux
(Python 3.10 and 3.12) and Windows (Python 3.12). It also runs Ruff, checks
the browser JavaScript syntax, and validates the workflow files with
`actionlint`. CodeQL analyzes Python and JavaScript on changes to `main`
and pull requests targeting it.

To publish a release, tag a commit already on `main` and push the tag:

```bash
git tag -a v1.2.3 -m "Release v1.2.3"
git push origin refs/tags/v1.2.3
```

After CI passes for the tag, GitHub Actions publishes a ZIP with the faucet
runtime files and a SHA-256 checksum. Download both files and verify them
with `sha256sum -c btq-faucet-v1.2.3.zip.sha256`. Extract the ZIP on the
machine that runs the testnet wallet and follow the setup above. Deployment
to the wallet host is a separate manual step.
