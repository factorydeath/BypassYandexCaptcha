"""End-to-end: solve the captcha and redeem the token on a real site.

The target here is cafe-fishka.ru, whose login form posts::

    POST https://cafe-fishka.ru/api/account/sendLoginCode
    {"phone": "+7(937) 322-0186", "recaptchaToken": "<spravka>"}

A successful redemption answers ``200`` with a JWT::

    {"token": "eyJ0eXAiOiJKV1Qi..."}

Two properties of the site matter when reproducing this:

* the phone number is rate limited ("Код авторизации уже был отправлен"),
  so only the first request per cooldown window returns 200;
* the token is single-use and bound to the sitekey it was minted for.

Both are visible in the response: a rejected captcha adds
``"recaptchaToken": ["Fail!"]`` to the error object, an accepted one does not.
"""

import asyncio
import sys

import aiohttp

from yandexcaptcha import YandexCaptchaSolver

SITEKEY = "ysc1_aVGEDGP1djc9vtp89mohqHcK8c9PzQ5fItG2Bert478a1d55"
HOST = "cafe-fishka.ru"
HREF = "https://cafe-fishka.ru/"
LOGIN_URL = "https://cafe-fishka.ru/api/account/sendLoginCode"
PHONE = "+7(937) 322-0186"


async def main() -> int:
    async with YandexCaptchaSolver(sitekey=SITEKEY, host=HOST, href=HREF) as solver:
        result = await solver.solve_detailed()
        print(f"captcha solved in {result.elapsed * 1000:.0f} ms (ip {result.ip})")

        headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "ru-RU,ru;q=0.6",
            "Cache-Control": "no-cache",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": f"https://{HOST}",
            "Pragma": "no-cache",
            "Priority": "u=1, i",
            "Referer": HREF,
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "User-Agent": solver.user_agent,
            "sec-ch-ua": '"Not-A.Brand";v="99", "Chromium";v="157", "Google Chrome";v="157"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Linux"',
        }

        async with aiohttp.ClientSession() as session, session.post(
            LOGIN_URL,
            json={"phone": PHONE, "recaptchaToken": result.token},
            headers=headers,
        ) as response:
            body = await response.text()
            print(f"sendLoginCode -> HTTP {response.status}")
            print(body)

            if response.status == 200:
                print("\nOK: the token was accepted and a session JWT was issued.")
                return 0
            if '"recaptchaToken"' in body:
                print("\nThe token itself was rejected.")
                return 2
            print("\nThe token passed; the site refused for an unrelated reason "
                  "(e.g. the phone cooldown).")
            return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
