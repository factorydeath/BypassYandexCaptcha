"""Unit tests for the PGreed cipher and fingerprint codec."""

from __future__ import annotations

import base64
import json

from yandexcaptcha.cipher import decrypt_value, encrypt_value, keystream
from yandexcaptcha.fingerprint import (
    FIELD_INDEX,
    REFERENCE_RDATA,
    REFERENCE_VALUES,
    Profile,
    decode_rdata,
)


def test_keystream_is_deterministic() -> None:
    assert keystream(0) == keystream(0)
    assert len(keystream(0)) == 64
    assert keystream(0) != keystream(1)


def test_reference_rdata_decrypts_to_known_values() -> None:
    assert REFERENCE_VALUES["a1"] == "ru-RU"
    assert REFERENCE_VALUES["a5"] == "Gecko"
    assert REFERENCE_VALUES["c2"] == "1680x1050"
    assert REFERENCE_VALUES["c6"] == "24"
    assert REFERENCE_VALUES["z1"] == "d41d8cd98f00b204e9800998ecf8427e"
    assert REFERENCE_VALUES["pgrdt"].isdigit()
    assert REFERENCE_VALUES["v"] == "6.3.1"


def test_field_roundtrip_matches_wire_bytes() -> None:
    raw = json.loads(base64.b64decode(REFERENCE_RDATA))
    for name, wire in raw.items():
        if name in ("v", "pgrd") or ";" not in wire:
            continue
        counter = int(wire.rsplit(";", 1)[1])
        plain = decrypt_value(wire)
        assert FIELD_INDEX[name] == counter
        assert encrypt_value(plain, counter) == wire, name


def test_profile_reencode_only_refreshes_timestamp() -> None:
    raw = json.loads(base64.b64decode(REFERENCE_RDATA))
    profile = Profile.from_rdata(REFERENCE_RDATA)
    rebuilt = json.loads(base64.b64decode(profile.to_rdata()))

    assert list(rebuilt) == list(raw)
    for name in raw:
        if name == "pgrdt":
            continue
        assert rebuilt[name] == raw[name], name

    refreshed = decrypt_value(rebuilt["pgrdt"])
    assert refreshed.isdigit()


def test_decode_rdata_returns_plain_text() -> None:
    values = decode_rdata(REFERENCE_RDATA)
    assert values["a2"] == "Google Inc."
    assert values["d7"] == "-180"


def test_profile_json_roundtrip(tmp_path) -> None:
    profile = Profile.reference().update(a1="en-US", c2="1920x1080")
    path = tmp_path / "profile.json"
    profile.to_json(path)

    restored = Profile.from_json(path)
    assert restored.values["a1"] == "en-US"
    assert restored.values["c2"] == "1920x1080"
    assert restored.indices == profile.indices
