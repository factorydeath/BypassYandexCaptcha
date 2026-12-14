"""The three ways to use the library.

Run::

    python examples/quickstart.py
"""

import asyncio

from yandexcaptcha import SyncSolver, solve, solve_detailed_sync

URL = "https://cafe-fishka.ru/"


async def async_one_shot() -> None:
    # The sitekey and host are discovered from the page.
    token = await solve(URL)
    print(f"async      : {token[:40]}…")


def sync_one_shot() -> None:
    result = solve_detailed_sync(URL)
    print(f"sync       : {result.token[:40]}…  {result.elapsed * 1000:.0f} ms  ip={result.ip}")


def sync_batch() -> None:
    # One event loop, one session, one worker pool for the whole batch.
    with SyncSolver(URL) as client:
        results = client.solve_many(5, concurrency=5)
        ok = [r for r in results if not isinstance(r, BaseException)]
        print(f"batch      : {len(ok)}/5 tokens, first={ok[0].token[:24]}…" if ok else "batch      : all failed")


if __name__ == "__main__":
    asyncio.run(async_one_shot())
    sync_one_shot()
    sync_batch()
