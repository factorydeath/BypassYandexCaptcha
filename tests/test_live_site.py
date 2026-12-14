"""Opt-in end-to-end test against a real site's API.

    YANDEXCAPTCHA_LIVE=1 pytest tests/test_live_site.py -s

The token is redeemed at cafe-fishka.ru, which validates it server-side and
issues a JWT.  That site rate limits the phone number, so the assertion accepts
either a 200 (code sent) or the phone-cooldown error.  A rejected captcha has a
different, unmistakable signature: the response then also complains about
``recaptchaToken``.
"""

from __future__ import annotations

import os

import aiohttp
import pytest

from yandexcaptcha import YandexCaptchaSolver

LIVE = os.environ.get("YANDEXCAPTCHA_LIVE") == "1"

SITEKEY = "ysc1_aVGEDGP1djc9vtp89mohqHcK8c9PzQ5fItG2Bert478a1d55"
HOST = "cafe-fishka.ru"
HREF = "https://cafe-fishka.ru/"
LOGIN_URL = "https://cafe-fishka.ru/api/account/sendLoginCode"
PHONE = os.environ.get("YANDEXCAPTCHA_TEST_PHONE", "+7(937) 322-0186")

HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "ru-RU,ru;q=0.6",
    "Cache-Control": "no-cache",
    "Content-Type": "application/json;charset=UTF-8",
    "Origin": f"https://{HOST}",
    "Pragma": "no-cache",
    "Referer": HREF,
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "sec-ch-ua": '"Not-A.Brand";v="99", "Chromium";v="157", "Google Chrome";v="157"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Linux"',
}


async def _redeem(session: aiohttp.ClientSession, token: str, user_agent: str) -> tuple[int, str]:
    headers = {**HEADERS, "User-Agent": user_agent}
    async with session.post(
        LOGIN_URL, json={"phone": PHONE, "recaptchaToken": token}, headers=headers
    ) as response:
        return response.status, await response.text()


@pytest.mark.skipif(not LIVE, reason="set YANDEXCAPTCHA_LIVE=1 to run live")
async def test_token_is_accepted_by_site_api() -> None:
    async with YandexCaptchaSolver(sitekey=SITEKEY, host=HOST, href=HREF) as solver:
        result = await solver.solve_detailed()

        async with aiohttp.ClientSession() as session:
            status, body = await _redeem(session, result.token, solver.user_agent)

            if status == 200:
                assert '"token"' in body
                return

            # The phone is throttled; the captcha itself must still be accepted.
            assert status == 422, body
            assert "phone" in body, body
            assert '"recaptchaToken"' not in body, f"captcha rejected: {body}"


@pytest.mark.skipif(not LIVE, reason="set YANDEXCAPTCHA_LIVE=1 to run live")
async def test_tampered_token_is_rejected_by_site_api() -> None:
    """Control test: a corrupted token must fail, proving the site validates it."""
    async with YandexCaptchaSolver(sitekey=SITEKEY, host=HOST, href=HREF) as solver:
        result = await solver.solve_detailed()

        async with aiohttp.ClientSession() as session:
            status, body = await _redeem(session, result.token[:-8] + "AAAAAAAA", solver.user_agent)

    assert status == 422, body
    assert '"recaptchaToken"' in body, body
