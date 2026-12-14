"""Settings loading: env, file, precedence and coercion."""

from __future__ import annotations

import json

import pytest

from yandexcaptcha.config import Settings


def test_env_loading_and_coercion() -> None:
    env = {
        "YANDEXCAPTCHA_SITEKEY": "ysc1_abc",
        "YANDEXCAPTCHA_HOST": "example.com",
        "YANDEXCAPTCHA_RETRIES": "5",
        "YANDEXCAPTCHA_TIMEOUT": "2.5",
        "YANDEXCAPTCHA_TEST": "true",
        "UNRELATED": "ignored",
    }
    settings = Settings.from_env(env)
    assert settings.sitekey == "ysc1_abc"
    assert settings.retries == 5
    assert settings.timeout == 2.5
    assert settings.test is True
    assert settings.lang is None


def test_file_overlays_env(tmp_path) -> None:
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps({"retries": 9, "lang": "en"}), encoding="utf-8")

    env = {"YANDEXCAPTCHA_RETRIES": "2", "YANDEXCAPTCHA_PROXY": "http://p:1"}
    settings = Settings.load(path, environ=env)
    assert settings.retries == 9  # file wins over env
    assert settings.lang == "en"
    assert settings.proxy == "http://p:1"  # env survives


def test_merge_rejects_unknown() -> None:
    with pytest.raises(TypeError):
        Settings().merge(nonsense=1)


def test_solver_kwargs_drops_none() -> None:
    settings = Settings(sitekey="ysc1_a", host="h", retries=2, timeout=None)
    kwargs = settings.solver_kwargs()
    assert kwargs["retries"] == 2
    assert "timeout" not in kwargs
    assert "sitekey" not in kwargs


def test_target_kwargs_and_has_target() -> None:
    assert Settings(url="https://x/").has_target()
    assert Settings(sitekey="ysc1_a", host="x").has_target()
    assert not Settings(sitekey="ysc1_a").has_target()
    assert Settings(sitekey="ysc1_a", host="x").target_kwargs() == {
        "sitekey": "ysc1_a",
        "host": "x",
    }


def test_repr_masks_secrets() -> None:
    shown = repr(Settings(sitekey="ysc1_abcdefghijklmnop", proxy="http://u:p@h:1"))
    assert "abcdefghijklmnop" not in shown
    assert "u:p@" not in shown
