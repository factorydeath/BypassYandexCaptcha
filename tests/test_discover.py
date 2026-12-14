"""Sitekey discovery helpers (offline: parsing only)."""

from __future__ import annotations

from yandexcaptcha.discover import (
    find_script_urls,
    find_sitekey,
    host_of,
    normalize_url,
)

KEY = "ysc1_aVGEDGP1djc9vtp89mohqHcK8c9PzQ5fItG2Bert478a1d55"


def test_attribute_wins() -> None:
    html = f'<div class="smart-captcha" data-sitekey="{KEY}"></div>'
    assert find_sitekey(html) == (KEY, "attribute")


def test_url_parameter() -> None:
    html = (
        '<script src="https://smartcaptcha.yandexcloud.net/captcha.js'
        f'?sitekey={KEY}&render=onload"></script>'
    )
    assert find_sitekey(html) == (KEY, "url-param")


def test_bare_literal() -> None:
    html = f'<script>window.cfg={{recaptcha:{{publicKey:"{KEY}"}}}}</script>'
    assert find_sitekey(html) == (KEY, "html")


def test_missing_key() -> None:
    assert find_sitekey("<html><body>no captcha here</body></html>") is None


def test_host_and_normalisation() -> None:
    assert host_of("https://cafe-fishka.ru/menu?x=1") == "cafe-fishka.ru"
    assert host_of("cafe-fishka.ru") == "cafe-fishka.ru"
    assert normalize_url("example.com") == "https://example.com/"
    assert normalize_url("https://example.com/a#frag") == "https://example.com/a"
    assert normalize_url("http://example.com") == "http://example.com/"


def test_script_discovery_is_same_origin_and_ranked() -> None:
    html = (
        '<script src="/app.js"></script>'
        '<script src="https://cdn.other.com/lib.js"></script>'
        '<script src="https://smartcaptcha.yandexcloud.net/captcha.js"></script>'
        '<script src="data:text/javascript,0"></script>'
    )
    urls = find_script_urls(html, "https://example.com/page")
    assert "https://cdn.other.com/lib.js" not in urls
    assert all(not u.startswith("data:") for u in urls)
    assert urls[0].endswith("captcha.js")
    assert len(urls) == 2
