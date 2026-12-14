"""High-level API surface, offline behaviour only."""

from __future__ import annotations

import pytest

from yandexcaptcha import SyncSolver, resolve_target


async def test_resolve_target_explicit_pair() -> None:
    sitekey, host, href = await resolve_target("ysc1_abc", "example.com")
    assert sitekey == "ysc1_abc"
    assert host == "example.com"
    assert href == "https://example.com/"


async def test_resolve_target_url_with_key_skips_network() -> None:
    sitekey, host, href = await resolve_target("ysc1_abc", url="https://example.com/login")
    assert (sitekey, host, href) == ("ysc1_abc", "example.com", "https://example.com/login")


async def test_resolve_target_requires_something() -> None:
    with pytest.raises(ValueError):
        await resolve_target()
    with pytest.raises(ValueError):
        await resolve_target(sitekey="ysc1_abc")  # no host


def test_sync_solver_lifecycle_without_network() -> None:
    client = SyncSolver(sitekey="ysc1_abc", host="example.com")
    assert "example.com" in repr(client)
    client.close()
    assert "closed" in repr(client)
    with pytest.raises(RuntimeError):
        client.solve()
    client.close()  # idempotent


def test_sync_solver_repr_does_not_leak_key() -> None:
    client = SyncSolver(sitekey="ysc1_abcdefghijklmnop", host="example.com")
    try:
        assert "abcdefghijklmnop" not in repr(client)
    finally:
        client.close()


def test_sync_solver_explicit_discovery() -> None:
    client = SyncSolver(sitekey="ysc1_abc", host="example.com")
    try:
        info = client.discover()
        assert info.sitekey == "ysc1_abc"
        assert info.host == "example.com"
        assert info.href == "https://example.com/"
        assert info.source == "explicit"
    finally:
        client.close()
