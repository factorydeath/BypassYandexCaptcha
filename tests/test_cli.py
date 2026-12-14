"""CLI parsing and output behaviour (no network)."""

from __future__ import annotations

import base64
import json

import pytest

from yandexcaptcha.cli import _build_parser, _payload, main
from yandexcaptcha.models import SolveResult


def parse(argv):
    return _build_parser().parse_args(argv)


def test_quiet_works_after_subcommand() -> None:
    assert parse(["solve", "https://x.com/", "-q"]).quiet is True


def test_quiet_works_before_subcommand() -> None:
    assert parse(["-q", "solve", "https://x.com/"]).quiet is True


def test_solve_defaults() -> None:
    args = parse(["solve", "https://x.com/"])
    assert args.format == "plain"
    assert args.targets == ["https://x.com/"]
    assert args.no_discovery is False


def test_solve_batch_flags() -> None:
    args = parse(["solve", "https://x.com/", "-n", "10", "-c", "4", "-f", "jsonl"])
    assert (args.count, args.concurrency, args.format) == (10, 4, "jsonl")


def test_unknown_format_rejected() -> None:
    with pytest.raises(SystemExit):
        parse(["solve", "https://x.com/", "-f", "yaml"])


def test_token_command(capsys) -> None:
    raw = "t=1794651595;i=10.0.0.1;D=ABC;u=1;h=6b3d"
    token = base64.b64encode(raw.encode()).decode()
    assert main(["token", token]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["i"] == "10.0.0.1"


def test_profile_show(capsys) -> None:
    assert main(["profile", "show"]) == 0
    out = capsys.readouterr().out
    assert "a1" in out and "ru-RU" in out


def test_payload_marks_failures() -> None:
    failed = _payload(ValueError("boom"))
    assert failed["ok"] is False
    assert failed["error"] == "ValueError"

    ok = _payload(SolveResult(token="abc", elapsed=0.1, attempts=1))
    assert ok["ok"] is True
    assert ok["elapsed_ms"] == 100


def test_discover_requires_url() -> None:
    with pytest.raises(SystemExit):
        parse(["discover"])


def test_emit_formats(capsys) -> None:
    from yandexcaptcha.cli import _emit

    results = [
        SolveResult(token="tok1", elapsed=1.25, attempts=1),
        RuntimeError("nope"),
    ]

    assert _emit(results, "plain", False) == 1
    out = capsys.readouterr()
    assert out.out.strip() == "tok1"
    assert "RuntimeError" in out.err

    assert _emit(results, "jsonl", False) == 1
    lines = capsys.readouterr().out.strip().splitlines()
    assert json.loads(lines[0])["token"] == "tok1"
    assert json.loads(lines[1])["ok"] is False

    assert _emit(results[:1], "env", False) == 0
    assert "YANDEXCAPTCHA_TOKEN=tok1" in capsys.readouterr().out

    assert _emit(results[:1], "shell", False) == 0
    assert capsys.readouterr().out.strip() == "tok1"

    assert _emit(results, "json", False) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["ok"] is True and payload[1]["ok"] is False


def test_collect_targets_from_settings() -> None:
    from yandexcaptcha.cli import _collect_targets
    from yandexcaptcha.config import Settings

    args = parse(["solve"])
    settings = Settings(sitekey="ysc1_abc", host="example.com")
    assert _collect_targets(args, settings) == [("ysc1_abc", "example.com", "https://example.com/")]


def test_flags_land_in_settings() -> None:
    from yandexcaptcha.cli import _load_settings

    args = parse(["solve", "--sitekey", "ysc1_abc", "--host", "example.com", "-n", "3", "-c", "2"])
    settings = _load_settings(args)
    assert settings.sitekey == "ysc1_abc"
    assert settings.host == "example.com"
    assert (settings.count, settings.concurrency) == (3, 2)


def test_collect_targets_from_url_defers_resolution() -> None:
    from yandexcaptcha.cli import _collect_targets
    from yandexcaptcha.config import Settings

    args = parse(["solve", "example.com/login"])
    triples = _collect_targets(args, Settings())
    assert triples == [("", "https://example.com/login", "")]


def test_collect_targets_sitekey_without_host_fails() -> None:
    from yandexcaptcha.cli import _collect_targets
    from yandexcaptcha.config import Settings

    args = parse(["solve", "ysc1_abc"])
    with pytest.raises(SystemExit):
        _collect_targets(args, Settings())
