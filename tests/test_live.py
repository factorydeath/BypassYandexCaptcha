"""Live end-to-end test. Skipped unless YANDEXCAPTCHA_LIVE=1.

    YANDEXCAPTCHA_LIVE=1 pytest tests/test_live.py -s
"""

from __future__ import annotations

import os

import pytest

from yandexcaptcha import YandexCaptchaSolver

LIVE = os.environ.get("YANDEXCAPTCHA_LIVE") == "1"
SITEKEY = os.environ.get(
    "YANDEXCAPTCHA_SITEKEY", "ysc1_aVGEDGP1djc9vtp89mohqHcK8c9PzQ5fItG2Bert478a1d55"
)
HOST = os.environ.get("YANDEXCAPTCHA_HOST", "cafe-fishka.ru")
HREF = os.environ.get("YANDEXCAPTCHA_HREF", "https://cafe-fishka.ru/")


@pytest.mark.skipif(not LIVE, reason="set YANDEXCAPTCHA_LIVE=1 to run live")
async def test_live_solve() -> None:
    async with YandexCaptchaSolver(sitekey=SITEKEY, host=HOST, href=HREF) as solver:
        result = await solver.solve_detailed()

    assert result.token
    assert result.attempts >= 1
    assert result.issued_at is not None
    assert result.ip


@pytest.mark.skipif(not LIVE, reason="set YANDEXCAPTCHA_LIVE=1 to run live")
async def test_live_batch() -> None:
    from yandexcaptcha import solve_many

    jobs = [{"sitekey": SITEKEY} for _ in range(5)]
    results = await solve_many(jobs, concurrency=5, host=HOST, href=HREF)

    tokens = [r.token for r in results if not isinstance(r, BaseException)]
    assert len(tokens) == 5
    assert len(set(tokens)) == 5
