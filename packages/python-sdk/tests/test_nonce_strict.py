"""Regresi nonce ketat wire-v3: base64 standard kanonik tepat 16 byte.

Kontrak (sama dengan PHP/Node/RN/Go):
- X-Nonce / X-Resp-Nonce wajib base64 standard kanonik tepat 16 byte
  (24 karakter berakhiran ``==``, re-encode identik). Tidak ada fallback zero.
- Server menolak nonce invalid dengan 400 SEBELUM replay/timestamp/decrypt/signature.
- Replay key memakai nonce kanonik dan tidak menyertakan timestamp.
"""

from __future__ import annotations

import base64
import json
from typing import Callable

import pytest

from securepayload import (
    BAD_REQUEST,
    UNAUTHORIZED,
    Options,
    SecurePayloadClient,
    SecurePayloadError,
    SecurePayloadServer,
)
from securepayload._canonical import aead_nonce_from, decode_nonce_strict, resp_aead_nonce_from
from securepayload._crypto import replay_cache_key

FIXED_TS = 1700000000
URL = "https://example.test/v1/pay?a=1&b=2"
VALID_NONCE = "AQEBAQEBAQEBAQEBAQEBAQ=="
VALID_RESP_NONCE = "AgICAgICAgICAgICAgICAg=="


def _invalid_nonces() -> list[str]:
    valid = VALID_NONCE
    return [
        "",
        valid.rstrip("="),  # padding hilang
        " " + valid,  # spasi depan
        valid + " ",  # spasi belakang
        valid[:4] + " " + valid[4:],  # spasi tengah
        valid[:4] + "\t" + valid[4:],  # tab
        valid[:4] + "\n" + valid[4:],  # newline
        valid[:-3] + "R==",  # pad bits non-kanonik (decode sama, re-encode 'Q')
        base64.b64encode(b"\x01" * 15).decode("ascii"),  # 15 byte
        base64.b64encode(b"\x01" * 17).decode("ascii"),  # 17 byte
        base64.urlsafe_b64encode(b"\xff" * 16).decode("ascii"),  # alfabet urlsafe
    ]


INVALID_NONCES = _invalid_nonces()


def _client(
    keys: dict,
    *,
    mode: str = "both",
    nonce: str = VALID_NONCE,
    nonce_generator=None,
) -> SecurePayloadClient:
    return SecurePayloadClient(
        Options(
            mode=mode,
            sign_alg="hmac",
            version="3",
            client_id=keys["clientId"],
            key_id=keys["keyId"],
            hmac_secret_raw=keys["hmacSecret"],
            aead_key_b64=keys["aeadKeyB64"],
            clock=lambda: FIXED_TS,
            nonce_generator=nonce_generator or (lambda: nonce),
            resp_nonce_generator=lambda: VALID_RESP_NONCE,
        )
    )


def _server(keys: dict, *, mode: str = "both", replay_store=None, resp_nonce: str = VALID_RESP_NONCE):
    return SecurePayloadServer(
        Options(
            mode=mode,
            sign_alg="hmac",
            version="3",
            clock=lambda: FIXED_TS,
            replay_store=replay_store,
            resp_nonce_generator=lambda: resp_nonce,
            key_loader=lambda cid, kid: {
                "hmac_secret": keys["hmacSecret"],
                "aead_key_b64": keys["aeadKeyB64"],
                "ed25519_public_key_b64": keys["ed25519ClientPublicB64"],
                "ed25519_secret_key_server_b64": keys["ed25519ServerSecretB64"],
            },
        )
    )


def _build_request(keys: dict, *, mode: str = "both"):
    return _client(keys, mode=mode).build_headers_and_body(URL, "POST", {"amount": 100})


# ----------------------------------------------------------------------
# Helper & primitif
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [b"\x00" * 16, b"\x01" * 16, b"\xff" * 16, bytes(range(16))],
)
def test_decode_nonce_strict_accepts_canonical_16_bytes(raw: bytes) -> None:
    b64 = base64.b64encode(raw).decode("ascii")
    assert decode_nonce_strict(b64) == raw


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_decode_nonce_strict_rejects_invalid_variants(bad: str) -> None:
    with pytest.raises(ValueError):
        decode_nonce_strict(bad)


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_aead_nonce_primitives_raise_on_invalid(bad: str) -> None:
    # Tanpa fallback zero byte: invalid wajib raise, bukan menghasilkan nonce.
    with pytest.raises(ValueError):
        aead_nonce_from(bad, "POST", "/v1/pay", "a=1")
    with pytest.raises(ValueError):
        resp_aead_nonce_from(bad, VALID_NONCE)


def test_aead_nonce_primitives_valid_still_24_bytes() -> None:
    assert len(aead_nonce_from(VALID_NONCE, "POST", "/v1/pay", "a=1")) == 24
    assert len(resp_aead_nonce_from(VALID_RESP_NONCE, VALID_NONCE)) == 24


# ----------------------------------------------------------------------
# Server verify
# ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["aead", "both"])
def test_server_accepts_valid_canonical_nonce(mode: str, standard_keys: dict) -> None:
    headers, body = _build_request(standard_keys, mode=mode)
    result = _server(standard_keys, mode=mode, replay_store=lambda k, ttl: True).verify(
        headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"}
    )
    assert result.ok, result.error
    assert result.json == {"amount": 100}


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_server_rejects_invalid_nonce_400_before_replay(bad: str, standard_keys: dict) -> None:
    headers, body = _build_request(standard_keys)
    mutated = dict(headers)
    mutated["X-Nonce"] = bad
    replay_calls: list[str] = []

    def store(cache_key: str, ttl: int) -> bool:
        replay_calls.append(cache_key)
        return True

    result = _server(standard_keys, replay_store=store).verify(
        mutated, body, "POST", "/v1/pay", {"a": "1", "b": "2"}
    )
    assert result.ok is False
    assert result.status == BAD_REQUEST
    assert replay_calls == []


def test_server_rejects_replay_same_nonce_401(standard_keys: dict) -> None:
    headers, body = _build_request(standard_keys)
    server = _server(standard_keys)
    first = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    second = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert first.ok, first.error
    assert second.ok is False
    assert second.status == UNAUTHORIZED


# ----------------------------------------------------------------------
# Auth-then-commit replay parity (jangan bakar/cemari nonce sebelum auth)
# ----------------------------------------------------------------------


def _tampered_signature(headers: dict) -> dict:
    mutated = dict(headers)
    mutated["X-Signature"] = base64.b64encode(b"\x00" * 32).decode("ascii")
    return mutated


def _tampered_aead_body(body: str) -> str:
    parsed = json.loads(body)
    ct = bytearray(base64.b64decode(parsed["__aead_b64"]))
    ct[0] ^= 0xFF
    return json.dumps({"__aead_b64": base64.b64encode(bytes(ct)).decode("ascii")})


def _recording_store() -> tuple[list[str], Callable[[str, int], bool]]:
    calls: list[str] = []
    seen: set[str] = set()

    def store(cache_key: str, ttl: int) -> bool:
        calls.append(cache_key)
        if cache_key in seen:
            return False
        seen.add(cache_key)
        return True

    return calls, store


@pytest.mark.parametrize("mode", ["hmac", "both"])
def test_fake_signature_does_not_consume_nonce_then_valid_succeeds(
    mode: str, standard_keys: dict
) -> None:
    headers, body = _build_request(standard_keys, mode=mode)
    replay_calls, store = _recording_store()
    server = _server(standard_keys, mode=mode, replay_store=store)

    bad = server.verify(
        _tampered_signature(headers), body, "POST", "/v1/pay", {"a": "1", "b": "2"}
    )
    assert bad.ok is False
    assert bad.status == UNAUTHORIZED
    assert replay_calls == []

    good = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert good.ok, good.error
    assert len(replay_calls) == 1

    replay = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert replay.ok is False
    assert replay.status == UNAUTHORIZED


@pytest.mark.parametrize("mode", ["aead", "both"])
def test_tampered_aead_does_not_consume_nonce_then_valid_succeeds(
    mode: str, standard_keys: dict
) -> None:
    headers, body = _build_request(standard_keys, mode=mode)
    replay_calls, store = _recording_store()
    server = _server(standard_keys, mode=mode, replay_store=store)

    bad = server.verify(
        headers, _tampered_aead_body(body), "POST", "/v1/pay", {"a": "1", "b": "2"}
    )
    assert bad.ok is False
    assert bad.status == UNAUTHORIZED
    assert replay_calls == []

    good = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert good.ok, good.error
    assert len(replay_calls) == 1

    replay = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert replay.ok is False
    assert replay.status == UNAUTHORIZED


@pytest.mark.parametrize(("mode", "tamper"), [("hmac", "sig"), ("aead", "aead"), ("both", "sig")])
def test_default_memory_store_not_poisoned_by_unauthenticated_request(
    mode: str, tamper: str, standard_keys: dict
) -> None:
    headers, body = _build_request(standard_keys, mode=mode)
    server = _server(standard_keys, mode=mode)

    if tamper == "sig":
        bad_headers, bad_body = _tampered_signature(headers), body
    else:
        bad_headers, bad_body = headers, _tampered_aead_body(body)

    bad = server.verify(bad_headers, bad_body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert bad.ok is False
    assert bad.status == UNAUTHORIZED

    good = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert good.ok, good.error

    replay = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert replay.ok is False
    assert replay.status == UNAUTHORIZED


def test_invalid_timestamp_rejected_before_replay_store(standard_keys: dict) -> None:
    headers, body = _build_request(standard_keys)
    mutated = dict(headers)
    mutated["X-Timestamp"] = str(FIXED_TS - 100000)
    replay_calls: list[str] = []

    def store(cache_key: str, ttl: int) -> bool:
        replay_calls.append(cache_key)
        return True
    # replay store tidak dipanggil pada timestamp invalid

    result = _server(standard_keys, replay_store=store).verify(
        mutated, body, "POST", "/v1/pay", {"a": "1", "b": "2"}
    )
    assert result.ok is False
    assert result.status == UNAUTHORIZED
    assert replay_calls == []


def test_replay_key_uses_canonical_nonce_without_timestamp(standard_keys: dict) -> None:
    seen: list[str] = []

    def store(cache_key: str, ttl: int) -> bool:
        seen.append(cache_key)
        return True

    server = _server(standard_keys, replay_store=store)
    for ts in (FIXED_TS, FIXED_TS + 1):
        client = SecurePayloadClient(
            Options(
                mode="both",
                sign_alg="hmac",
                version="3",
                client_id=standard_keys["clientId"],
                key_id=standard_keys["keyId"],
                hmac_secret_raw=standard_keys["hmacSecret"],
                aead_key_b64=standard_keys["aeadKeyB64"],
                clock=lambda ts=ts: ts,
                nonce_generator=lambda: VALID_NONCE,
            )
        )
        headers, body = client.build_headers_and_body(URL, "POST", {"amount": 100})
        result = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
        assert result.ok, result.error

    expected = replay_cache_key(standard_keys["clientId"], standard_keys["keyId"], VALID_NONCE)
    assert seen == [expected, expected]


# ----------------------------------------------------------------------
# Client request builder
# ----------------------------------------------------------------------


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_client_rejects_invalid_generated_nonce(bad: str, standard_keys: dict) -> None:
    with pytest.raises(SecurePayloadError) as exc:
        _client(standard_keys, nonce_generator=lambda: bad).build_headers_and_body(
            URL, "POST", {"amount": 100}
        )
    assert exc.value.status == BAD_REQUEST


# ----------------------------------------------------------------------
# Response builder & verifier
# ----------------------------------------------------------------------


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_response_builder_rejects_invalid_request_nonce(bad: str, standard_keys: dict) -> None:
    headers, _ = _build_request(standard_keys)
    mutated = dict(headers)
    mutated["X-Nonce"] = bad
    with pytest.raises(SecurePayloadError) as exc:
        _server(standard_keys).build_response(mutated, {"ok": True})
    assert exc.value.status == BAD_REQUEST


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_response_builder_rejects_invalid_generated_nonce(bad: str, standard_keys: dict) -> None:
    headers, _ = _build_request(standard_keys)
    with pytest.raises(SecurePayloadError) as exc:
        _server(standard_keys, resp_nonce=bad).build_response(headers, {"ok": True})
    assert exc.value.status == BAD_REQUEST


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_verify_response_rejects_invalid_req_nonce_arg(bad: str, standard_keys: dict) -> None:
    req_headers, _ = _build_request(standard_keys)
    resp_headers, resp_body = _server(standard_keys).build_response(req_headers, {"ok": True})
    result = _client(standard_keys).verify_response(resp_headers, resp_body, bad)
    assert result.ok is False
    assert result.status == BAD_REQUEST


@pytest.mark.parametrize("bad", INVALID_NONCES)
def test_verify_response_rejects_invalid_resp_nonce_header(bad: str, standard_keys: dict) -> None:
    req_headers, _ = _build_request(standard_keys)
    resp_headers, resp_body = _server(standard_keys).build_response(req_headers, {"ok": True})
    mutated = dict(resp_headers)
    mutated["X-Resp-Nonce"] = bad
    result = _client(standard_keys).verify_response(mutated, resp_body, VALID_NONCE)
    assert result.ok is False
    assert result.status == BAD_REQUEST


@pytest.mark.parametrize("mode", ["aead", "both"])
def test_response_roundtrip_with_valid_nonce_ok(mode: str, standard_keys: dict) -> None:
    req_headers, _ = _build_request(standard_keys, mode=mode)
    resp_headers, resp_body = _server(standard_keys, mode=mode).build_response(req_headers, {"ok": True})
    result = _client(standard_keys, mode=mode).verify_response(resp_headers, resp_body, VALID_NONCE)
    assert result.ok, result.error
    assert result.json == {"ok": True}
