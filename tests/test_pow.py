"""Proof-of-work tests."""

from __future__ import annotations

import time

from yandexcaptcha.pow import PowSolver, _meets_complexity, solve_sync

PREFIX = "743D313739343635313330363B703D66653935363032342D31383333613632332D65306332663739372D66383463323237363B633D31303B643D43344541393245363246324335324235413143433034463836454443364230363B"


def test_complexity_helper() -> None:
    assert _meets_complexity(b"\x00\x00", 10)
    assert not _meets_complexity(b"\x20\x00", 10)
    assert _meets_complexity(b"\x00", 8)
    assert not _meets_complexity(b"\x01", 8)


def test_sync_solve_meets_target() -> None:
    solution = solve_sync(PREFIX, 12)
    digest = __import__("hashlib").sha256(bytes.fromhex(PREFIX) + bytes.fromhex(solution.nonce)).digest()
    assert _meets_complexity(digest, 12)
    assert len(solution.nonce) == 32

    stamp = int(solution.nonce[:16], 16)
    assert abs(stamp - time.time() * 1000) < 60_000


async def test_async_solve_inline() -> None:
    async with PowSolver(workers=1) as solver:
        solution = await solver.solve(PREFIX, 10)
    assert solution.complexity == 10
    assert solution.prefix == PREFIX
    assert len(solution.nonce) == 32


async def test_async_solve_pool() -> None:
    async with PowSolver(workers=2, inline_bits=8) as solver:
        solution = await solver.solve(PREFIX, 14)
    digest = __import__("hashlib").sha256(bytes.fromhex(PREFIX) + bytes.fromhex(solution.nonce)).digest()
    assert _meets_complexity(digest, 14)
