"""Protocol/DB tests that never touch the network."""

from __future__ import annotations

import base64
import json

from yandexcaptcha.models import SolveResult
from yandexcaptcha.solver import YandexCaptchaSolver


def test_decode_plain_token() -> None:
    token = "d=1794650783;i=178.214.117.4;D=ABC;t=1794650783;h=28948dd4"
    info = SolveResult.decode_token(token)
    assert info["i"] == "178.214.117.4"
    assert info["t"] == "1794650783"


def test_decode_base64_token() -> None:
    raw = "t=1794651595;i=178.214.117.4;D=ABC;u=1;h=6b3d"
    token = base64.b64encode(raw.encode()).decode()
    info = SolveResult.decode_token(token)
    assert info["i"] == "178.214.117.4"
    assert info["h"] == "6b3d"


def test_result_helpers() -> None:
    raw = "t=1794651595;i=10.0.0.1;D=ABC;u=1;h=6b3d"
    token = base64.b64encode(raw.encode()).decode()
    result = SolveResult(token=token, elapsed=0.1, attempts=1)
    assert result.ip == "10.0.0.1"
    assert result.issued_at == 1794651595
    assert result.age is not None


def test_url_and_payload_shape() -> None:
    solver = YandexCaptchaSolver(sitekey="ysc1_test", host="example.com")
    assert solver._url.startswith("https://smartcaptcha.yandexcloud.net/check?")
    assert "sitekey=ysc1_test" in solver._url
    assert "href=https%3A%2F%2Fexample.com%2F" in solver._url
    assert solver._build_task_body() == "sitekey=ysc1_test"

    body = solver._build_submit_body(
        __import__("yandexcaptcha.models", fromlist=["CaptchaTask"]).CaptchaTask(
            captcha_key="KEY",
            captcha_type="checkbox",
            unique_key="1",
            pow=__import__("yandexcaptcha.models", fromlist=["PowChallenge"]).PowChallenge(
                prefix="abcd", complexity=10
            ),
        ),
        "0011223344556677",
        7,
    )
    fields = dict(part.split("=", 1) for part in body.split("&"))
    assert fields["key"] == "KEY"
    assert fields["sitekey"] == "ysc1_test"
    assert fields["lang"] == "ru"
    assert fields["test"] == "false"
    assert fields["webview"] == "false"

    pdata = json.loads(base64.b64decode(fields["pdata"]))
    assert pdata["powPrefix"] == "abcd"
    assert pdata["powCalcTime"] == 7
    assert pdata["powNonce"] == "0011223344556677"

    rdata = json.loads(base64.b64decode(fields["rdata"]))
    assert rdata["v"] == "6.3.1"
    assert "pgrd" in rdata
