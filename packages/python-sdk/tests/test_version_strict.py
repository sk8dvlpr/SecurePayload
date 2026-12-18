"""Regresi versi protokol ketat wire-v3: hanya string ``"3"`` yang diterima.

- ``Options(version=...)`` menolak nilai lain (termasuk ``"5"``/``"4"``/``""``/non-string)
  dengan ``SecurePayloadError`` status 400 (fail-closed, tidak ada downgrade semantik).
- Constructor & seluruh jalur publik client/server (build, verify, build_response,
  verify_response) menutup versi yang dimutasi setelah konstruksi.
"""

from __future__ import annotations

import pytest

from securepayload import (
    BAD_REQUEST,
    Options,
    SecurePayloadClient,
    SecurePayloadError,
    SecurePayloadServer,
)
from securepayload.types import validate_version

FIXED_TS = 1700000000
URL = "https://example.test/v1/pay?a=1&b=2"
VALID_NONCE = "AQEBAQEBAQEBAQEBAQEBAQ=="
VALID_RESP_NONCE = "AgICAgICAgICAgICAgICAg=="

BAD_VERSIONS = ["5", "4", "2", "", "03", "3 ", "v3", " 3", 3, 5, None, True, ["3"]]


@pytest.mark.parametrize("bad", BAD_VERSIONS)
def test_options_rejects_unsupported_version(bad: object, standard_keys: dict) -> None:
    with pytest.raises(SecurePayloadError) as exc:
        Options(
            version=bad,  # type: ignore[arg-type]
            client_id=standard_keys["clientId"],
            key_id=standard_keys["keyId"],
            hmac_secret_raw=standard_keys["hmacSecret"],
        )
    assert exc.value.status == BAD_REQUEST


@pytest.mark.parametrize("bad", BAD_VERSIONS)
def test_validate_version_rejects(bad: object) -> None:
    with pytest.raises(SecurePayloadError) as exc:
        validate_version(bad)
    assert exc.value.status == BAD_REQUEST


def test_validate_version_accepts_v3() -> None:
    validate_version("3")


def test_options_default_version_is_3() -> None:
    o = Options()
    assert o.version == "3"


def _client(standard_keys: dict) -> SecurePayloadClient:
    return SecurePayloadClient(
        Options(
            mode="both",
            sign_alg="hmac",
            version="3",
            client_id=standard_keys["clientId"],
            key_id=standard_keys["keyId"],
            hmac_secret_raw=standard_keys["hmacSecret"],
            aead_key_b64=standard_keys["aeadKeyB64"],
            clock=lambda: FIXED_TS,
            nonce_generator=lambda: VALID_NONCE,
            resp_nonce_generator=lambda: VALID_RESP_NONCE,
        )
    )


def _server(standard_keys: dict) -> SecurePayloadServer:
    return SecurePayloadServer(
        Options(
            mode="both",
            sign_alg="hmac",
            version="3",
            clock=lambda: FIXED_TS,
            replay_store=lambda cache_key, ttl: True,
            resp_nonce_generator=lambda: VALID_RESP_NONCE,
            key_loader=lambda cid, kid: {
                "hmac_secret": standard_keys["hmacSecret"],
                "aead_key_b64": standard_keys["aeadKeyB64"],
                "ed25519_public_key_b64": standard_keys["ed25519ClientPublicB64"],
                "ed25519_secret_key_server_b64": standard_keys["ed25519ServerSecretB64"],
            },
        )
    )


def _mutated(options: Options, version: object) -> object:
    options.version = version  # type: ignore[assignment]
    return options


@pytest.mark.parametrize("bad", ["5", "4", "", 3, None])
def test_client_constructor_rejects_mutated_options(bad: object, standard_keys: dict) -> None:
    options = Options(version="3")
    _mutated(options, bad)
    with pytest.raises(SecurePayloadError) as exc:
        SecurePayloadClient(options)
    assert exc.value.status == BAD_REQUEST


@pytest.mark.parametrize("bad", ["5", "4", "", 3, None])
def test_server_constructor_rejects_mutated_options(bad: object, standard_keys: dict) -> None:
    options = Options(version="3")
    _mutated(options, bad)
    with pytest.raises(SecurePayloadError) as exc:
        SecurePayloadServer(options)
    assert exc.value.status == BAD_REQUEST


@pytest.mark.parametrize("bad", ["5", "4", "", 3, None])
def test_client_build_and_verify_response_reject_mutated_version(
    bad: object, standard_keys: dict
) -> None:
    req_headers, _ = _client(standard_keys).build_headers_and_body(URL, "POST", {"amount": 100})
    resp_headers, resp_body = _server(standard_keys).build_response(req_headers, {"ok": True})

    client = _client(standard_keys)
    _mutated(client._o, bad)
    with pytest.raises(SecurePayloadError) as exc:
        client.build_headers_and_body(URL, "POST", {"amount": 100})
    assert exc.value.status == BAD_REQUEST

    with pytest.raises(SecurePayloadError) as exc:
        client.verify_response_or_throw(resp_headers, resp_body, VALID_NONCE)
    assert exc.value.status == BAD_REQUEST

    result = client.verify_response(resp_headers, resp_body, VALID_NONCE)
    assert result.ok is False
    assert result.status == BAD_REQUEST


@pytest.mark.parametrize("bad", ["5", "4", "", 3, None])
def test_server_verify_and_build_response_reject_mutated_version(
    bad: object, standard_keys: dict
) -> None:
    req_headers, req_body = _client(standard_keys).build_headers_and_body(
        URL, "POST", {"amount": 100}
    )

    server = _server(standard_keys)
    _mutated(server._o, bad)

    result = server.verify(req_headers, req_body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert result.ok is False
    assert result.status == BAD_REQUEST

    with pytest.raises(SecurePayloadError) as exc:
        server.verify_or_throw(req_headers, req_body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert exc.value.status == BAD_REQUEST

    with pytest.raises(SecurePayloadError) as exc:
        server.build_response(req_headers, {"ok": True})
    assert exc.value.status == BAD_REQUEST


def test_v3_roundtrip_still_valid(standard_keys: dict) -> None:
    client = _client(standard_keys)
    server = _server(standard_keys)
    headers, body = client.build_headers_and_body(URL, "POST", {"amount": 100})
    result = server.verify(headers, body, "POST", "/v1/pay", {"a": "1", "b": "2"})
    assert result.ok, result.error
    resp_headers, resp_body = server.build_response(headers, {"ok": True})
    verified = client.verify_response(resp_headers, resp_body, VALID_NONCE)
    assert verified.ok, verified.error
    assert verified.json == {"ok": True}
