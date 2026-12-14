# yandexcaptcha

[![ci](https://github.com/factorydeath/BypassYandexCaptcha/actions/workflows/ci.yml/badge.svg)](https://github.com/factorydeath/BypassYandexCaptcha/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230)](https://github.com/astral-sh/ruff)
[![typed: mypy](https://img.shields.io/badge/typed-mypy-blue)](https://mypy-lang.org/)

Solver for **Yandex SmartCaptcha in invisible mode** — the background check that
runs without showing a checkbox or an image. It returns the `spravka` token the
widget normally hands to `onSuccess`, i.e. exactly the value a site backend
forwards to the SmartCaptcha `validate` API.

No browser, no Selenium, no Playwright, no third-party captcha service. Two HTTP
requests, a proof-of-work and a locally re-encoded browser fingerprint.

- **async and sync** — `await solve(url)` or `solve_sync(url)`; `SyncSolver` for batches
- **sitekey auto-discovery** — pass a page URL, not a project-specific constant
- **one dependency** — `aiohttp`
- **~0.4–1.2 s per token**, unlimited parallelism with a shared session
- **CLI** with `solve`, `discover`, `verify`, `doctor`

```
$ yandexcaptcha solve https://cafe-fishka.ru/
dD0xNzk0NjUxOTE5O2k9MTc4LjIxNC4xMTcuNDtEPUUwMTZBOTEyNThDMkRGQURE…
```

## Contents

- [Install](#install)
- [30 seconds](#30-seconds)
- [Recipes](#recipes)
- [CLI reference](#cli-reference)
- [Configuration](#configuration)
- [API](#api)
- [How it works](#how-it-works)
- [Limits and troubleshooting](#limits-and-troubleshooting)
- [Verified end-to-end](#verified-end-to-end)
- [Development](#development)
- [Layout](#layout)

## Install

```bash
python -m venv venv && . venv/bin/activate
pip install -e .            # install from a local checkout
```

Or straight from GitHub:

```bash
pip install "git+https://github.com/factorydeath/BypassYandexCaptcha.git"
```

Python 3.10+, `aiohttp>=3.9`.

Or run it from a container:

```bash
docker build -t yandexcaptcha .
docker run --rm yandexcaptcha solve https://cafe-fishka.ru/
```

## 30 seconds

### CLI

```bash
yandexcaptcha solve https://cafe-fishka.ru/            # sitekey found automatically
yandexcaptcha solve https://cafe-fishka.ru/ -n 50 -c 10 -f jsonl > tokens.jsonl
yandexcaptcha discover https://cafe-fishka.ru/         # just the sitekey/host/href
yandexcaptcha token 'dD0xNzk0…'                        # decode a token
yandexcaptcha doctor --url https://cafe-fishka.ru/     # self-test
```

### Python, async

```python
import asyncio
from yandexcaptcha import solve

async def main():
    token = await solve("https://cafe-fishka.ru/")
    print(token)

asyncio.run(main())
```

### Python, sync

```python
from yandexcaptcha import solve_sync

token = solve_sync("https://cafe-fishka.ru/")
```

Both accept an explicit key instead of a URL:

```python
token = solve_sync(sitekey="ysc1_aVGED…", host="cafe-fishka.ru")
```

### Many tokens

`SyncSolver` keeps the event loop, the HTTP session and the PoW worker pool warm,
so each token costs only its two requests:

```python
from yandexcaptcha import SyncSolver

with SyncSolver("https://cafe-fishka.ru/") as client:
    tokens = client.tokens(100, concurrency=20)
```

Async equivalent:

```python
from yandexcaptcha import YandexCaptchaSolver

async with YandexCaptchaSolver(sitekey=KEY, host=HOST) as solver:
    for _ in range(10):
        print(await solver.solve())          # session stays open
```

or, for a one-off batch:

```python
from yandexcaptcha import solve_many

jobs = [{"sitekey": KEY} for _ in range(100)]
results = await solve_many(jobs, concurrency=20, host=HOST, href=HREF)
tokens = [r.token for r in results if not isinstance(r, BaseException)]
```

## Recipes

### Details about a token

```python
from yandexcaptcha import solve_detailed_sync

result = solve_detailed_sync("https://cafe-fishka.ru/")
result.token        # spravka string
result.elapsed      # seconds
result.attempts     # submission rounds
result.ip           # IP embedded in the token
result.issued_at    # unix time embedded in the token
result.to_dict()    # JSON-friendly view
```

### Redeem a token at your API

`verify` mints a token, substitutes it into a request body and reports whether
the backend accepted it:

```bash
yandexcaptcha verify https://site.example/api/login \
    --url https://site.example/ \
    --body '{"phone":"+7(900) 000-00-00","recaptchaToken":"{{token}}"}' \
    --origin https://site.example
```

Exit code is `0` on 2xx, `2` otherwise; the response body is printed as JSON.

### Proxies

Every common dialect is supported, with no extra dependency:

| scheme | notes |
|---|---|
| `http://`, `https://` | HTTP CONNECT; auth via `user:pass@` |
| `socks5://`, `socks5h://` | SOCKS5, username/password auth, remote DNS |
| `socks4://`, `socks4a://` | SOCKS4; `socks4` resolves locally, `socks4a` at the proxy |
| `host:port:user:pass` | dialect detected on first connect |
| `host:port` | no auth, dialect detected |

```python
token = await solve(URL, proxy="socks5://user:pass@10.0.0.1:1080")
token = await solve(URL, proxy="10.0.0.1:1080:user:pass")   # detected as SOCKS5
```

A batch can spread over a pool instead of a single address:

```python
from yandexcaptcha import solve_many

results = await solve_many(
    [{"sitekey": KEY} for _ in range(100)],
    host=HOST,
    proxy="proxies.txt",        # file, list, or ProxyPool
    concurrency=20,
    proxy_strategy="round-robin",   # or "random" / "sticky"
)
```

Each job starts on a different proxy; if one fails at the transport level, the
job is retried through the next entry, and the dead proxy is skipped afterwards.
With `SyncSolver`:

```python
with SyncSolver(URL, proxy="proxies.txt") as client:
    tokens = client.tokens(100, concurrency=20)
```

Check a list before using it — this reports the exit IP and latency of each
entry, and tells you what scheme a bare `host:port:user:pass` really speaks:

```bash
yandexcaptcha proxy check proxies.txt
yandexcaptcha proxy check 10.0.0.1:1080:user:pass -f json
```

```
OK   socks5://10.0.0.1:1080 (auth)             ip=203.0.113.7        412 ms
FAIL socks5://10.0.0.9:1080                    SOCKS5: connection refused
```

From the command line:

```bash
yandexcaptcha solve URL --proxy socks5://user:pass@10.0.0.1:1080
yandexcaptcha solve URL -n 50 -c 10 --proxy-file proxies.txt
export YANDEXCAPTCHA_PROXY_FILE=proxies.txt
```

Mint and redeem through the **same** egress IP — the token is IP-bound.
`verify --proxy …` mints and redeems through that proxy, so both sides match.

### Custom fingerprint

```python
from yandexcaptcha import Profile, YandexCaptchaSolver

profile = Profile.reference().randomize()
profile.update(c2="1920x1080", c3="1920x1080", a1="en-US", a4="en-US")

solver = YandexCaptchaSolver(sitekey=KEY, host=HOST, profile=profile)
```

A profile can be a `Profile`, an `rdata` string, a field mapping, or a path to a
JSON file produced by `yandexcaptcha profile decode`.

### Embedding in a synchronous codebase

```python
import requests
from yandexcaptcha import SyncSolver

with SyncSolver("https://site.example/") as captcha:
    token = captcha.solve()
    response = requests.post(
        "https://site.example/api/login",
        json={"phone": PHONE, "recaptchaToken": token},
        headers={"Origin": "https://site.example", "Referer": "https://site.example/"},
    )
```

### As an HTTP service

See [`examples/fastapi_service.py`](examples/fastapi_service.py) — one endpoint,
`GET /token?url=…`, plus a concurrency guard.

## CLI reference

```
yandexcaptcha [-v] [-q] [--config FILE] COMMAND ...
```

| command | purpose |
|---|---|
| `solve [TARGET…]` | mint tokens; targets are page URLs or `ysc1_` keys |
| `discover URL…` | print sitekey / host / href (and where it was found) |
| `verify ENDPOINT` | redeem a token, or mint one and redeem it |
| `doctor` | check Python, aiohttp, proxy, network, discovery, a full solve |
| `proxy check [PROXY…]` | probe proxies, print exit IP and latency |
| `profile decode\|encode\|show` | inspect and rebuild fingerprints |
| `token VALUE` | decode a `spravka` token |

`solve` options:

| flag | meaning |
|---|---|
| `-s/--sitekey`, `--host`, `--href` | explicit target, skips discovery |
| `--url` | page to discover the key from |
| `-n/--count` | tokens per target (default 1) |
| `-c/--concurrency` | parallel solves (default 8) |
| `-f/--format` | `plain`, `json`, `jsonl`, `env`, `shell` |
| `--stdin` | read additional targets from stdin, one per line |
| `--no-discovery` | never fetch a page to resolve the key |
| `--proxy` | proxy URL, `host:port:user:pass`, or a file of them |
| `--proxy-file` | rotate the batch over a proxy list |
| `--proxy-strategy round-robin\|random\|sticky` | how a batch picks from the pool |
| `--cipher a\|b` | PGreed build for fresh payloads (see PROTOCOL.md) |
| `--profile`, `--randomize`, `--lang`, `--timeout`, `--retries`, `--user-agent` | passthrough |

Formats: `plain` prints one token per line; `json` a single array; `jsonl` one
object per line; `env` prints `YANDEXCAPTCHA_TOKEN=…`; `shell` prints a
shell-quoted token.

Exit codes: `0` all good, `1` partial success, `2` failure, `3` interactive
challenge (the server wants an image; change egress IP).

Pipelines:

```bash
cat sites.txt | yandexcaptcha solve --stdin -n 5 -f jsonl | jq -r .token
TOKEN=$(yandexcaptcha solve URL -f shell)
```

## Configuration

Precedence: explicit flags → `--config file` → environment.

```bash
export YANDEXCAPTCHA_URL=https://cafe-fishka.ru/
export YANDEXCAPTCHA_CONCURRENCY=10
export YANDEXCAPTCHA_PROXY=http://user:pass@host:8080
yandexcaptcha solve -n 20          # everything comes from the environment
```

```json
// config.json
{"sitekey": "ysc1_aVGED…", "host": "cafe-fishka.ru", "retries": 5, "lang": "ru"}
```

```bash
yandexcaptcha --config config.json solve -n 5
```

Supported variables: `YANDEXCAPTCHA_SITEKEY`, `_HOST`, `_HREF`, `_URL`,
`_PROXY`, `_PROXY_FILE`, `_PROXY_STRATEGY`, `_CIPHER`, `_LANG`, `_USER_AGENT`,
`_TIMEOUT`, `_RETRIES`, `_CONCURRENCY`, `_COUNT`, `_PROFILE`.

## API

| symbol | description |
|---|---|
| `solve(...) -> str` | async one-shot, accepts `url=` or `sitekey`/`host` |
| `solve_sync(...) -> str` | blocking one-shot |
| `solve_detailed(...) -> SolveResult` | async one-shot with metadata |
| `solve_many(jobs, concurrency=…)` | async batch, exceptions returned in place |
| `solve_many_for_url(url, count=…)` | discover once, mint N tokens |
| `SyncSolver(url \| sitekey, host)` | warm-loop sync client: `solve`, `tokens`, `solve_many` |
| `discover(url)` / `discover_sync(url)` | sitekey discovery |
| `YandexCaptchaSolver(...)` | full-control core solver (context manager) |
| `Profile` | fingerprint model: `reference()`, `randomize()`, `from_rdata()`, `to_rdata()` |
| `Proxy`, `parse_proxy()`, `load_proxies()` | proxy parsing for every scheme |
| `ProxyPool`, `probe_proxy()` | rotation, failover and health checks |
| `CipherSpec`, `SPECS` | PGreed parameter sets (`SPEC_A`, `SPEC_B`) |

`YandexCaptchaSolver` accepts `lang`, `test`, `webview`, `metadata`,
`user_agent`, `profile`, `proxy`, `timeout`, `retries`, `retry_backoff`,
`min_delay`, `max_delay`, `pow_workers`, `connector_limit`, `session`,
`verify_ssl`, `endpoint`, `rng`.

Errors all derive from `YandexCaptchaError`:

| exception | meaning |
|---|---|
| `ChallengeRequiredError` | server escalated to an image/silhouette task; `.kind`, `.image`, `.challenge` |
| `CaptchaRejectedError` | retries exhausted without a challenge |
| `CaptchaTaskError` | task endpoint returned something unusable |
| `ProtocolError` | unexpected response shape |
| `TransportError` | timeout / network / non-200 (`.status`) |

## How it works

1. `POST /check?host=…&sitekey=…&href=…` with `sitekey=…` → task key + PoW prefix.
2. Solve the PoW locally: `sha256(prefix ‖ nonce)` with `complexity` leading zero
   bits, nonce starting with the current time in milliseconds.
3. Build `rdata`: ~100 browser fields, each encrypted with the PGreed stream
   cipher (a ChaCha variant with a fixed state embedded in the shipped bundle),
   plus a fresh `pgrdt` timestamp.
4. `POST` `rdata`, `key`, `pdata`, `picasso`, `sitekey`, `lang`, `test`,
   `webview`, `tdata` → `{"status":"ok","spravka":"…"}`.

The cipher was recovered from the production bundle and reimplemented in
[`yandexcaptcha/cipher.py`](yandexcaptcha/cipher.py); message formats and the
constants are documented in [`PROTOCOL.md`](PROTOCOL.md).

## Limits and troubleshooting

- **The token is bound to the egress IP** (`i=` inside the token) and to the
  sitekey, and is single-use. Mint and redeem from the same IP.
- **Interactive challenge (`silhouette`/`image`)** means Yandex does not trust
  the current IP/session. Retrying does not help; rotate the IP. Heavy solving
  from one address triggers it after a few dozen tokens — pace requests, use
  proxies, or randomize the profile.
- **User-Agent must look like a browser.** A `curl` UA is escalated immediately.
- **`PASS/FAIL` diagnosis**: `yandexcaptcha doctor --url …` names the failing
  stage (network, discovery or solve).
- **The fingerprint goes stale** only when Yandex ships a new PGreed version.
  Refresh it from a real capture:

  ```bash
  yandexcaptcha profile decode --har capture.har > profile.json
  # edit fields, then:
  yandexcaptcha profile encode profile.json
  ```

## Verified end-to-end

Against `cafe-fishka.ru`, whose login form posts
`{"phone": …, "recaptchaToken": …}`:

```
captcha solved in 877 ms (ip 178.214.117.4)
sendLoginCode -> HTTP 200
{"token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...","data":{"phone":"79373220186","code":5545}}
```

Control runs show the site genuinely validates the value:

| submitted | result |
|---|---|
| fresh token | `200` + JWT, or `422` with only `phone: ["Код авторизации уже был отправлен"]` (site-side SMS cooldown) |
| corrupted token | `422` + `recaptchaToken: ["Fail!"]` |
| replayed token | `422` + `recaptchaToken: ["Fail!"]` |
| token from another sitekey | `422` + `recaptchaToken: ["Fail!"]` |

```bash
python examples/end_to_end_login.py
YANDEXCAPTCHA_LIVE=1 pytest tests/test_live_site.py -q
```

## Development

```bash
make dev        # editable install with dev extras
make test       # offline suite
make live       # tests against the real service
make lint fmt typecheck
make build
```

## Layout

```
yandexcaptcha/
  api.py         solve / solve_sync / SyncSolver — the ergonomic layer
  discover.py    sitekey discovery from HTML, widget URLs and scripts
  config.py      env + JSON config
  solver.py      YandexCaptchaSolver, solve_many
  cipher.py      PGreed stream cipher
  fingerprint.py profile model, bundled capture, rdata codec
  pow.py         async proof-of-work
  models.py      CaptchaTask / PowChallenge / SolveResult
  cli.py         python -m yandexcaptcha
examples/        quickstart, sync client, discovery, FastAPI service, e2e login
tests/           offline suite + opt-in live tests
```

MIT licensed.
