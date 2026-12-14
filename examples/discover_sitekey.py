"""Find the SmartCaptcha sitekey of a page.

    python examples/discover_sitekey.py https://cafe-fishka.ru/
"""

import sys

from yandexcaptcha import discover_sync

for url in sys.argv[1:] or ["https://cafe-fishka.ru/"]:
    try:
        info = discover_sync(url)
    except Exception as exc:
        print(f"{url}: {type(exc).__name__}: {exc}")
        continue
    print(f"url     : {info.url}")
    print(f"sitekey : {info.sitekey}")
    print(f"host    : {info.host}")
    print(f"href    : {info.href}")
    print(f"source  : {info.source}")
    if info.scanned:
        print(f"scanned : {len(info.scanned)} script(s)")
