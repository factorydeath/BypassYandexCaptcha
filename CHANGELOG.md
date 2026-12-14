# Changelog

## 2.1.0

Proxies of every common dialect, plus support for the second PGreed build.

### Added

- `yandexcaptcha.proxy`: `Proxy`, `parse_proxy()`, `load_proxies()`, `resolve_pool()`, `detect_proxy()`, `connector_for()`, `request_proxy()`, `probe_proxy()`, `ProxyPool`, `ProxyHealth`.
- `SocksConnector` — dependency-free SOCKS4/4a/5 client on plain asyncio, including username/password auth and remote DNS, layered under aiohttp so `https://` targets work unchanged.
- HTTP/HTTPS proxies through aiohttp's native `proxy=` argument; `https://` proxies get TLS to the proxy itself.
- Dialect auto-detection for bare `host:port[:user:pass]` entries by sniffing the first byte the server sends.
- `ProxyPool` with `round-robin`, `random` and `sticky` strategies, dead-entry skipping and per-job failover on `TransportError`.
- `proxy check` CLI command (`table`, `json`, `jsonl`) reporting exit IP and latency; `doctor` probes the configured proxy.
- `--proxy`, `--proxy-file`, `--proxy-strategy`, `--cipher`; `YANDEXCAPTCHA_PROXY_FILE`, `_PROXY_STRATEGY`, `_CIPHER`.
- `CipherSpec` with `SPEC_A` (18 rounds) and `SPEC_B` (13 rounds) — both builds are served by `captchapgrd` at the same time and both are accepted by the backend. `Profile.from_rdata()` detects the build from a capture.
- `tests/test_proxy.py` — SOCKS4/4a/5 handshakes against in-process servers, detection, pool rotation and connector wiring.

### Changed

- Distribution renamed to `bypass-yandex-captcha`; the `yandex-captcha-solver`
  name on PyPI belongs to an unrelated project.
- `proxy=` accepts a URL, a `host:port:user:pass` entry, a file path, a list of any of those, or a `ProxyPool` everywhere a proxy is taken (`YandexCaptchaSolver`, `solve()`, `discover()`, `solve_many()`, CLI, `verify`).
- `solve_many()` spreads a batch over the pool and retries a job through the next entry when the transport fails; with a pool each job gets its own session, since a SOCKS tunnel lives on the connector.
- `verify --proxy …` mints and redeems through the same egress address (the token is IP-bound).

## 2.0.0

Turned the library into a drop-in utility.

### Added

- `solve()`, `solve_detailed()`, `solve_sync()`, `solve_detailed_sync()` — one-call helpers that accept either a page URL or a `sitekey`/`host` pair.
- `SyncSolver` — long-lived synchronous client with a warm event loop, HTTP session and PoW pool; `solve()`, `tokens()`, `solve_many()`.
- `discover()` / `discover_sync()` / `discover_many()` — automatic sitekey discovery from markup, `data-sitekey`, widget URLs and linked scripts.
- CLI commands `discover`, `verify`, `doctor`; `solve` now accepts URLs directly, `--stdin`, `-n/--count`, `-c/--concurrency` and output formats `plain`, `json`, `jsonl`, `env`, `shell`.
- `--config FILE` plus `YANDEXCAPTCHA_*` environment variables for every setting.
- `SolveResult.to_dict()`, `.claims`; `enable_logging()`.
- `py.typed`, `MANIFEST.in`, license, Makefile, changelog.

### Changed

- `solve_many()` accepts a `progress` callback and returns results in job order.
- `YandexCaptchaSolver` gained `from_url()` and a `session` property; a profile may now be a path to a JSON file.
- `-q/--quiet` and `-v/--verbose` work before and after the subcommand.

## 1.0.0

- First working release: PGreed cipher, fingerprint re-encoding, async PoW, `YandexCaptchaSolver`, CLI, live end-to-end verification against a real site.
