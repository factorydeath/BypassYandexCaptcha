"""Expose the solver as a tiny HTTP service.

Useful when your application is not Python, or when you want one process to
hold the session and the worker pool while workers request tokens.

    pip install fastapi uvicorn
    uvicorn examples.fastapi_service:app --port 8000

    curl -s 'http://localhost:8000/token?url=https://cafe-fishka.ru/' | jq
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from yandexcaptcha import ChallengeRequiredError, YandexCaptchaError, solve_detailed

# A small cache of warm solvers keeps repeated calls cheap.  A real deployment
# would key this by (sitekey, host) and bound its size.
_semaphore = asyncio.Semaphore(20)


class TokenOut(BaseModel):
    token: str
    ip: str | None
    issued_at: int | None
    elapsed_ms: int


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(title="yandexcaptcha", lifespan=lifespan)


@app.get("/token", response_model=TokenOut)
async def token(url: str = Query(..., description="page URL protected by SmartCaptcha")) -> TokenOut:
    async with _semaphore:
        try:
            result = await solve_detailed(url)
        except ChallengeRequiredError as exc:
            raise HTTPException(
                status_code=409,
                detail={"error": "challenge", "kind": exc.kind},
            ) from exc
        except YandexCaptchaError as exc:
            raise HTTPException(
                status_code=502, detail={"error": type(exc).__name__, "message": str(exc)}
            ) from exc

    return TokenOut(
        token=result.token,
        ip=result.ip,
        issued_at=result.issued_at,
        elapsed_ms=round(result.elapsed * 1000),
    )
