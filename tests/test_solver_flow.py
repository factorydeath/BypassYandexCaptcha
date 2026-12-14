"""Full solve flow against a fake transport.

This exercises everything except the network: task parsing, PoW, payload
construction, retries, challenge detection and token extraction.
"""

from __future__ import annotations

import json
import urllib.parse

import pytest

from yandexcaptcha import (
    ChallengeRequiredError,
    Profile,
    SolveResult,
    YandexCaptchaSolver,
)

TASK = {
    "status": "failed",
    "unique_key": "9756546763151769990",
    "captcha": {"key": "KEY_abc_2/1794651834/deadbeef", "type": "checkbox", "d": "", "k": ""},
    "pow": {"prefix": "743d3137393436353b", "complexity": 4},
}

OK = {"status": "ok", "spravka": "dD0xNzk0NjUxOTE5O2k9MTAuMC4wLjE7RD1BQkM7dT0xO2g9NmIzZA=="}

CHALLENGE = {
    "status": "failed",
    "unique_key": "1",
    "captcha": {"key": "K", "type": "silhouette", "image": "https://example/img"},
}

FAILED = {
    "status": "failed",
    "unique_key": "1",
    "captcha": {"key": "K", "type": "checkbox"},
}


class FakeResponse:
    def __init__(self, payload: dict) -> None:
        self.status = 200
        self._body = json.dumps(payload).encode()

    async def read(self) -> bytes:
        return self._body

    async def __aenter__(self) -> FakeResponse:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False


class FakeSession:
    """Minimal stand-in for aiohttp.ClientSession."""

    closed = False

    def __init__(self, payloads: list[dict]) -> None:
        self.payloads = list(payloads)
        self.requests: list[dict] = []

    def post(self, url: str, **kwargs: object) -> FakeResponse:
        self.requests.append({"url": url, **kwargs})
        return FakeResponse(self.payloads.pop(0))

    async def close(self) -> None:
        pass


def make_solver(payloads: list[dict], **options: object) -> tuple[YandexCaptchaSolver, FakeSession]:
    session = FakeSession(payloads)
    solver = YandexCaptchaSolver(
        sitekey="ysc1_test", host="example.com", session=session, **options  # type: ignore[arg-type]
    )
    return solver, session


async def test_happy_path_builds_valid_payloads() -> None:
    solver, session = make_solver([TASK, OK])
    result = await solver.solve_detailed()

    assert isinstance(result, SolveResult)
    assert result.token == OK["spravka"]
    assert result.attempts == 1
    assert result.ip == "10.0.0.1"
    assert result.task is not None and result.task.captcha_key == TASK["captcha"]["key"]

    assert len(session.requests) == 2
    first, second = session.requests

    # Request 1: bare sitekey, browser-like headers, target metadata in the URL.
    assert first["data"] == b"sitekey=ysc1_test"
    assert "host=example.com" in first["url"]
    assert "href=https%3A%2F%2Fexample.com%2F" in first["url"]
    headers = first["headers"]
    assert headers["User-Agent"].startswith("Mozilla/5.0")
    assert headers["Content-Type"] == "text/plain;charset=UTF-8"

    # Request 2: the real submission.
    body = dict(urllib.parse.parse_qsl(second["data"].decode()))
    assert body["key"] == TASK["captcha"]["key"]
    assert body["sitekey"] == "ysc1_test"
    assert body["test"] == "false"

    pdata = json.loads(__import__("base64").b64decode(body["pdata"]))
    assert pdata["powPrefix"] == TASK["pow"]["prefix"]
    assert len(bytes.fromhex(pdata["powNonce"])) >= 8

    rdata = Profile.from_rdata(body["rdata"])
    assert rdata.values["a1"] == "ru-RU"
    assert rdata.values["v"] == "6.3.1"

    picasso = json.loads(__import__("base64").b64decode(body["picasso"]))
    assert len(picasso) == 2
    tdata = json.loads(__import__("base64").b64decode(body["tdata"]))
    assert tdata["keyboard"]["total"] == 0


async def test_retry_after_plain_failure() -> None:
    solver, session = make_solver([TASK, FAILED, TASK, OK], retries=2, retry_backoff=0)
    result = await solver.solve_detailed()

    assert result.token == OK["spravka"]
    assert result.attempts == 2
    assert len(session.requests) == 4


async def test_challenge_raises_immediately() -> None:
    solver, _ = make_solver([TASK, CHALLENGE])
    with pytest.raises(ChallengeRequiredError) as caught:
        await solver.solve_detailed()
    assert caught.value.kind == "silhouette"
    assert caught.value.image == "https://example/img"


async def test_exhausted_retries_raise_rejected() -> None:
    from yandexcaptcha import CaptchaRejectedError

    solver, _ = make_solver([TASK, FAILED, TASK, FAILED], retries=2, retry_backoff=0)
    with pytest.raises(CaptchaRejectedError):
        await solver.solve_detailed()


async def test_randomize_changes_screen() -> None:
    solver, _ = make_solver([TASK, OK], randomize=True)
    body = solver._build_submit_body(
        solver._parse_task(TASK), "00" * 16, 1  # noqa: SLF001
    )
    fields = dict(urllib.parse.parse_qsl(body))
    assert "x" in Profile.from_rdata(fields["rdata"]).values["c2"]
