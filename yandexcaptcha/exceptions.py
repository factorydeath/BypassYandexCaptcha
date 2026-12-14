"""Exceptions raised by the solver."""

from __future__ import annotations

from typing import Any


class YandexCaptchaError(Exception):
    """Base class for every solver error."""


class CaptchaTaskError(YandexCaptchaError):
    """The task endpoint returned something the solver cannot use."""


class CaptchaRejectedError(YandexCaptchaError):
    """The submission was rejected and no token was issued."""

    def __init__(self, message: str, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.payload = payload or {}


class ChallengeRequiredError(YandexCaptchaError):
    """The server escalated to an interactive challenge (image, silhouette...).

    Invisible solves normally never raise this.  When it happens the payload
    carries the challenge object so it can be handed to a human/OCR pipeline or
    retried on a different egress IP.
    """

    def __init__(self, challenge: dict[str, Any], payload: dict[str, Any] | None = None) -> None:
        kind = challenge.get("type", "unknown")
        super().__init__(f"interactive challenge required: {kind}")
        self.challenge = challenge
        self.payload = payload or {}

    @property
    def kind(self) -> str:
        return str(self.challenge.get("type", "unknown"))

    @property
    def image(self) -> str | None:
        image = self.challenge.get("image") or self.challenge.get("d")
        return image if isinstance(image, str) and image else None


class ProtocolError(YandexCaptchaError):
    """Unexpected response shape or an internal consistency failure."""


class TransportError(YandexCaptchaError):
    """Network level failure (timeout, connection reset, bad status)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status
