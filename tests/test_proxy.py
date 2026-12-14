"""Proxy parsing, pools and the real SOCKS handshakes.

The handshake tests run against in-process SOCKS4/SOCKS5 servers, so they cover
the wire protocol without touching the network.
"""

from __future__ import annotations

import asyncio
import struct

import aiohttp
import pytest

from yandexcaptcha.proxy import (
    Proxy,
    ProxyPool,
    SocksConnector,
    connector_for,
    detect_proxy,
    parse_proxy,
    probe_proxy,
    request_proxy,
    resolve_pool,
)
from yandexcaptcha.solver import YandexCaptchaSolver


# --------------------------------------------------------------------------- parsing
def test_parse_url_forms() -> None:
    http = parse_proxy("http://user:p%40ss@proxy.example:8080")
    assert (http.scheme, http.host, http.port) == ("http", "proxy.example", 8080)
    assert (http.username, http.password) == ("user", "p@ss")
    assert http.is_http and not http.is_socks

    https = parse_proxy("https://proxy.example:8443")
    assert https.scheme == "https" and https.port == 8443

    socks5 = parse_proxy("socks5://u:p@127.0.0.1:1080")
    assert socks5.is_socks5 and socks5.is_socks and not socks5.is_http

    socks4a = parse_proxy("socks4a://proxy.example:1080")
    assert socks4a.is_socks4 and socks4a.scheme == "socks4a"

    assert parse_proxy("socks5h://h:1080").is_socks5


def test_parse_compact_forms() -> None:
    compact = parse_proxy("138.99.37.222:9414:W7WH5f:01Fjf2")
    assert (compact.host, compact.port, compact.username, compact.password) == (
        "138.99.37.222",
        9414,
        "W7WH5f",
        "01Fjf2",
    )
    assert compact.needs_detection

    prefixed = parse_proxy("socks4:1.2.3.4:1080:user:pass")
    assert prefixed.scheme == "socks4"
    assert (prefixed.username, prefixed.password) == ("user", "pass")

    plain = parse_proxy("10.0.0.1:3128")
    assert (plain.host, plain.port, plain.username) == ("10.0.0.1", 3128, None)

    bare = parse_proxy("10.0.0.1")
    assert bare.port == 1080


def test_parse_rejects_nonsense() -> None:
    with pytest.raises(ValueError):
        parse_proxy("")
    with pytest.raises(ValueError):
        parse_proxy("ftp://host:21")
    with pytest.raises(ValueError):
        parse_proxy("1:2:3")


def test_url_rendering_keeps_credentials_and_brackets() -> None:
    proxy = parse_proxy("socks5://u:p@[2001:db8::1]:1080")
    assert proxy.host == "2001:db8::1"
    assert proxy.url == "socks5://u:p@[2001:db8::1]:1080"
    assert "p@" not in parse_proxy("http://u:p@h:1").anonymized()


def test_resolve_pool_from_file(tmp_path) -> None:
    path = tmp_path / "proxies.txt"
    path.write_text(
        "# comment\nsocks5://a:1080\n\nhttp://b:8080\nhost:1081:u:p\n", encoding="utf-8"
    )
    pool = resolve_pool(str(path))
    assert [p.host for p in pool] == ["a", "b", "host"]
    assert pool[2].username == "u"


def test_resolve_pool_accepts_many_shapes() -> None:
    assert resolve_pool(None) == []
    single = Proxy("h", 1080, scheme="socks5")
    assert resolve_pool(single) == [single]
    assert len(resolve_pool(["socks5://a:1", Proxy("b", 2, scheme="http")])) == 2


# --------------------------------------------------------------------------- pools
def _pool(strategy: str = "round-robin") -> ProxyPool:
    return ProxyPool(
        [parse_proxy("http://a:1"), parse_proxy("http://b:2"), parse_proxy("http://c:3")],
        strategy=strategy,
    )


def test_round_robin_rotates_per_job() -> None:
    pool = _pool()
    first = [p.host for p in pool.order(0)]
    second = [p.host for p in pool.order(1)]
    third = [p.host for p in pool.order(2)]
    assert first == ["a", "b", "c"]
    assert second == ["b", "c", "a"]
    assert third == ["c", "a", "b"]


def test_round_robin_next_advances_cursor() -> None:
    pool = _pool()
    assert [pool.next().host for _ in range(4)] == ["a", "b", "c", "a"]


def test_sticky_and_random() -> None:
    sticky = _pool("sticky")
    assert [p.host for p in sticky.order(2)] == ["a", "b", "c"]
    randomised = _pool("random")
    hosts = [p.host for p in randomised.order(0)]
    assert sorted(hosts) == ["a", "b", "c"]


def test_dead_proxies_are_skipped_but_never_all() -> None:
    pool = _pool()
    pool.mark_dead(pool[0])
    assert [p.host for p in pool.order(0)] == ["b", "c"]
    pool.mark_alive(pool[0])
    assert len(pool.order(0)) == 3
    for proxy in list(pool):
        pool.mark_dead(proxy)
    assert len(pool.order(0)) == 3  # fall back to everything rather than nothing


def test_unknown_strategy_rejected() -> None:
    with pytest.raises(ValueError):
        ProxyPool([], strategy="magic")


# --------------------------------------------------------------------------- wiring
async def test_connector_and_request_proxy() -> None:
    socks = parse_proxy("socks5://h:1080")
    socks_connector = connector_for(socks)
    assert isinstance(socks_connector, SocksConnector)
    await socks_connector.close()
    assert request_proxy(socks) is None

    http = parse_proxy("http://u:p@h:8080")
    connector = connector_for(http)
    assert not isinstance(connector, SocksConnector)
    await connector.close()
    assert request_proxy(http) == "http://u:p@h:8080"

    assert request_proxy(None) is None


# --------------------------------------------------------------------------- fake servers
class FakeHttp:
    """Tiny HTTP/1.1 server that answers one request with a fixed body."""

    def __init__(self, body: bytes = b"hello") -> None:
        self.body = body
        self.port = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(len(self.body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + self.body
        )
        await writer.drain()
        writer.close()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def __aenter__(self) -> FakeHttp:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()


class FakeSocks5:
    """SOCKS5 server with username/password auth, relaying to the real target."""

    def __init__(self, username: str = "u", password: str = "p") -> None:
        self.username = username.encode()
        self.password = password.encode()
        self.port = 0
        self.connections = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def __aenter__(self) -> FakeSocks5:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            version, count = await reader.readexactly(2)
            assert version == 5
            methods = await reader.readexactly(count)
            if 2 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x02")
            await writer.drain()

            _ver, ulen = await reader.readexactly(2)
            user = await reader.readexactly(ulen)
            plen = (await reader.readexactly(1))[0]
            password = await reader.readexactly(plen)
            ok = user == self.username and password == self.password
            writer.write(b"\x01\x00" if ok else b"\x01\x01")
            await writer.drain()
            if not ok:
                return

            _ver, cmd, _rsv, atyp = await reader.readexactly(4)
            assert cmd == 1
            if atyp == 1:
                host = ".".join(str(b) for b in await reader.readexactly(4))
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode()
            else:  # pragma: no cover
                raise AssertionError(f"unexpected atyp {atyp}")
            port = struct.unpack("!H", await reader.readexactly(2))[0]

            upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            async def pump(src, dst):
                try:
                    while chunk := await src.read(65536):
                        dst.write(chunk)
                        await dst.drain()
                finally:
                    dst.close()

            await asyncio.gather(
                pump(reader, upstream_writer), pump(upstream_reader, writer)
            )
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


async def test_socks5_connector_reaches_http_target() -> None:
    async with FakeHttp(b"payload") as http, FakeSocks5() as socks:
        connector = SocksConnector(parse_proxy(f"socks5://u:p@127.0.0.1:{socks.port}"))
        async with (
            aiohttp.ClientSession(connector=connector) as session,
            session.get(f"http://127.0.0.1:{http.port}/") as response,
        ):
            assert await response.text() == "payload"
        assert socks.connections == 1


async def test_socks5_connector_rejects_bad_credentials() -> None:
    async with FakeHttp() as http, FakeSocks5() as socks:
        connector = SocksConnector(parse_proxy(f"socks5://u:wrong@127.0.0.1:{socks.port}"))
        async with aiohttp.ClientSession(connector=connector) as session:
            with pytest.raises(aiohttp.ClientError):
                async with session.get(f"http://127.0.0.1:{http.port}/"):
                    pass


class FakeSocks4:
    """SOCKS4/4a server.  ``socks4a`` mode accepts a hostname target."""

    def __init__(self, allow_hostname: bool = True) -> None:
        self.allow_hostname = allow_hostname
        self.port = 0
        self.host_seen: str | None = None
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def __aenter__(self) -> FakeSocks4:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            version, command = await reader.readexactly(2)
            if version != 4:
                writer.write(b"\x00")  # answer a SOCKS5 greeting negatively
                await writer.drain()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            raw_ip = await reader.readexactly(4)
            user = b""
            while (byte := await reader.readexactly(1)) != b"\x00":
                user += byte
            if raw_ip == b"\x00\x00\x00\x01":
                if not self.allow_hostname:
                    writer.write(b"\x00\x5b" + b"\x00" * 6)
                    await writer.drain()
                    return
                name = b""
                while (byte := await reader.readexactly(1)) != b"\x00":
                    name += byte
                host = name.decode()
            else:
                host = ".".join(str(b) for b in raw_ip)
            self.host_seen = host

            up_reader, up_writer = await asyncio.open_connection(host, port)
            writer.write(b"\x00\x5a" + b"\x00" * 6)
            await writer.drain()

            async def pump(src, dst):
                try:
                    while chunk := await src.read(65536):
                        dst.write(chunk)
                        await dst.drain()
                finally:
                    dst.close()

            await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


async def test_socks4a_connector_resolves_hostname_at_proxy() -> None:
    async with FakeHttp(b"legacy") as http, FakeSocks4() as socks:
        connector = SocksConnector(parse_proxy(f"socks4a://127.0.0.1:{socks.port}"))
        async with (
            aiohttp.ClientSession(connector=connector) as session,
            session.get(f"http://localhost:{http.port}/") as response,
        ):
            assert await response.text() == "legacy"
        assert socks.host_seen == "localhost"


async def test_socks4_resolves_hostnames_locally() -> None:
    # Plain SOCKS4 has no name field, so the client resolves to IPv4 first.
    async with FakeHttp(b"resolved") as http, FakeSocks4(allow_hostname=False) as socks:
        connector = SocksConnector(parse_proxy(f"socks4://127.0.0.1:{socks.port}"))
        async with (
            aiohttp.ClientSession(connector=connector) as session,
            session.get(f"http://localhost:{http.port}/") as response,
        ):
            assert await response.text() == "resolved"
        assert socks.host_seen == "127.0.0.1"


async def test_detect_proxy_recognises_socks4() -> None:
    async with FakeSocks4() as socks:
        detected = await detect_proxy(f"127.0.0.1:{socks.port}", timeout=5)
    assert detected.scheme == "socks4"


async def test_detect_proxy_recognises_socks5() -> None:
    async with FakeSocks5() as socks:
        detected = await detect_proxy(f"127.0.0.1:{socks.port}:u:p", timeout=5)
        assert detected.scheme == "socks5"


class _HttpBanner:
    """Minimal HTTP proxy stand-in: answers anything with a status line."""

    def __init__(self) -> None:
        self.port = 0
        self._server: asyncio.AbstractServer | None = None

    async def __aenter__(self) -> _HttpBanner:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        await writer.drain()
        writer.close()


async def test_detect_proxy_recognises_http() -> None:
    async with _HttpBanner() as banner:
        detected = await detect_proxy(f"127.0.0.1:{banner.port}", timeout=5)
    assert detected.scheme == "http"


async def test_socks_connector_detects_auto_entry() -> None:
    # `host:port:user:pass` carries no scheme; the connector sniffs it on connect.
    async with FakeHttp(b"auto") as http, FakeSocks5() as socks:
        entry = f"127.0.0.1:{socks.port}:u:p"
        connector = SocksConnector(parse_proxy(entry))
        assert connector.proxy.needs_detection
        async with (
            aiohttp.ClientSession(connector=connector) as session,
            session.get(f"http://127.0.0.1:{http.port}/") as response,
        ):
            assert await response.text() == "auto"
        assert connector.proxy.scheme == "socks5"


async def test_solver_builds_its_own_session_for_socks() -> None:
    shared = aiohttp.ClientSession()
    try:
        solver = YandexCaptchaSolver(
            sitekey="ysc1_test",
            host="example.com",
            proxy="socks5://127.0.0.1:1",
            session=shared,
        )
        own = await solver._ensure_session()
        assert own is not shared
        await solver.aclose()
    finally:
        await shared.close()


async def test_solver_reuses_its_own_socks_session(monkeypatch) -> None:
    """Свою сессию с SOCKS-коннектором solver переиспользует, а не бросает."""
    import yandexcaptcha.solver as solver_mod

    created: list = []

    class FakeSession:
        closed = False

        def __init__(self, **kwargs) -> None:
            created.append(self)

        async def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(solver_mod.aiohttp, "ClientSession", FakeSession)
    solver = YandexCaptchaSolver(
        sitekey="ysc1_test", host="example.com", proxy="socks5://127.0.0.1:1"
    )
    try:
        first = await solver._ensure_session()  # запрос задачи
        second = await solver._ensure_session()  # отправка решения
        assert first is second
        assert len(created) == 1
    finally:
        await solver.aclose()
    assert first.closed


async def test_solver_keeps_caller_session_for_http_proxy() -> None:
    shared = aiohttp.ClientSession()
    try:
        solver = YandexCaptchaSolver(
            sitekey="ysc1_test",
            host="example.com",
            proxy="http://127.0.0.1:1",
            session=shared,
        )
        assert await solver._ensure_session() is shared
        await solver.aclose()
    finally:
        await shared.close()


async def test_probe_proxy_reports_failure_quickly() -> None:
    health = await probe_proxy("socks5://127.0.0.1:9", timeout=3)
    assert health.ok is False
    assert health.error
