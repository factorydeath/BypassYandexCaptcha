"""Yandex SmartCaptcha (invisible mode) solver — pure aiohttp, fully async.

Quick start::

    from yandexcaptcha import solve_sync

    token = solve_sync("https://example.com/")        # sitekey auto-discovered
    token = solve_sync(sitekey="ysc1_...", host="example.com")

Async::

    from yandexcaptcha import solve

    token = await solve("https://example.com/")

Batch, reusing one session and worker pool, from synchronous code::

    from yandexcaptcha import SyncSolver

    with SyncSolver("https://example.com/") as client:
        tokens = client.tokens(50, concurrency=10)

Proxies of every common dialect are supported (HTTP/HTTPS and SOCKS4/4a/5):

    token = await solve(URL, proxy="socks5://user:pass@host:1080")
    token = await solve(URL, proxy="host:1080:user:pass")   # dialect detected
"""

from __future__ import annotations

import logging

from .api import (
    SyncSolver,
    resolve_target,
    solve,
    solve_detailed,
    solve_detailed_sync,
    solve_many_for_url,
    solve_sync,
)
from .cipher import (
    DEFAULT_SPEC,
    SPEC_A,
    SPEC_B,
    SPECS,
    CipherSpec,
    resolve_spec,
)
from .discover import (
    DiscoveryError,
    SiteKeyInfo,
    discover,
    discover_many,
    discover_sync,
    find_sitekey,
    host_of,
    normalize_url,
)
from .exceptions import (
    CaptchaRejectedError,
    CaptchaTaskError,
    ChallengeRequiredError,
    ProtocolError,
    TransportError,
    YandexCaptchaError,
)
from .fingerprint import (
    FIELD_INDEX,
    PGREED_BLOB,
    PGREED_VERSION,
    REFERENCE_RDATA,
    Profile,
    build_rdata,
    decode_rdata,
)
from .models import CaptchaTask, PowChallenge, SolveResult
from .pow import PowSolution, PowSolver
from .proxy import (
    Proxy,
    ProxyHealth,
    ProxyPool,
    SocksConnector,
    detect_proxy,
    load_proxies,
    parse_proxy,
    probe_proxy,
    resolve_pool,
)
from .solver import DEFAULT_ENDPOINT, DEFAULT_UA, YandexCaptchaSolver, solve_many

__version__ = "2.1.0"

__all__ = [
    # high level
    "solve",
    "solve_sync",
    "solve_detailed",
    "solve_detailed_sync",
    "solve_many",
    "solve_many_for_url",
    "SyncSolver",
    "resolve_target",
    # core
    "YandexCaptchaSolver",
    "DEFAULT_ENDPOINT",
    "DEFAULT_UA",
    # discovery
    "discover",
    "discover_sync",
    "discover_many",
    "find_sitekey",
    "host_of",
    "normalize_url",
    "DiscoveryError",
    "SiteKeyInfo",
    # proxies
    "Proxy",
    "ProxyPool",
    "ProxyHealth",
    "SocksConnector",
    "parse_proxy",
    "load_proxies",
    "resolve_pool",
    "detect_proxy",
    "probe_proxy",
    # cipher
    "CipherSpec",
    "SPECS",
    "SPEC_A",
    "SPEC_B",
    "DEFAULT_SPEC",
    "resolve_spec",
    # fingerprints
    "Profile",
    "build_rdata",
    "decode_rdata",
    "REFERENCE_RDATA",
    "FIELD_INDEX",
    "PGREED_BLOB",
    "PGREED_VERSION",
    # models
    "CaptchaTask",
    "PowChallenge",
    "PowSolution",
    "PowSolver",
    "SolveResult",
    # errors
    "YandexCaptchaError",
    "CaptchaRejectedError",
    "CaptchaTaskError",
    "ChallengeRequiredError",
    "ProtocolError",
    "TransportError",
    "__version__",
]


def enable_logging(level: int | str = logging.INFO) -> None:
    """Attach a stderr handler to the ``yandexcaptcha`` logger.

    Library code never configures logging on import; call this from an
    application's entry point instead::

        yandexcaptcha.enable_logging("DEBUG")
    """
    logger = logging.getLogger("yandexcaptcha")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(level)
