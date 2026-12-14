"""Spread a batch over a proxy pool, checking the entries first.

Every shape below is accepted: a file of `host:port:user:pass` entries, a list
of URLs, or an explicit `ProxyPool`.  The dialect of a bare entry is detected on
first connect, so a mixed list works too.

    python examples/proxy_pool.py             # uses proxies.txt
    python examples/proxy_pool.py pool.txt
"""

from __future__ import annotations

import asyncio
import sys

from yandexcaptcha import (
    ChallengeRequiredError,
    ProxyPool,
    discover,
    load_proxies,
    probe_proxy,
    solve_many,
)

URL = "https://cafe-fishka.ru/"
COUNT = 12
CONCURRENCY = 6
SOURCE = sys.argv[1] if len(sys.argv) > 1 else "proxies.txt"


async def main() -> None:
    proxies = load_proxies(SOURCE)
    print(f"{len(proxies)} entries from {SOURCE}")

    health = await asyncio.gather(*(probe_proxy(p) for p in proxies))
    for item in health:
        state = f"{item.ip:<16} {(item.latency or 0) * 1000:6.0f} ms" if item.ok else item.error
        print(f"{'OK  ' if item.ok else 'FAIL'} {item.proxy.anonymized():<44} {state}")

    live = [item.proxy for item in health if item.ok]
    if not live:
        print("no working proxies")
        return

    pool = ProxyPool(live, strategy="round-robin")
    info = await discover(URL, proxy=pool.next())
    print(f"sitekey: {info.sitekey}")

    results = await solve_many(
        [{} for _ in range(COUNT)],
        sitekey=info.sitekey,
        host=info.host,
        href=info.href,
        concurrency=CONCURRENCY,
        proxy=pool,
    )

    tokens = 0
    for index, result in enumerate(results, start=1):
        if isinstance(result, ChallengeRequiredError):
            print(f"{index:02d} challenge: {result.kind} — rotate the IP")
        elif isinstance(result, BaseException):
            print(f"{index:02d} error: {type(result).__name__}: {result}")
        else:
            tokens += 1
            print(f"{index:02d} {result.elapsed * 1000:5.0f} ms  {result.token[:32]}…")

    print(f"\n{tokens}/{COUNT} tokens")


if __name__ == "__main__":
    asyncio.run(main())
