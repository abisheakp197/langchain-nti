"""
Cryptographic correctness tests for langchain-nti.
"""

import json
import pytest
from langchain_nti import NTICallbackHandler


def test_sign_and_verify_valid_output() -> None:
    handler = NTICallbackHandler(agent_id="crypto_agent")
    signed_payload = handler.sign_output("Data payload 123")

    assert isinstance(signed_payload, dict)
    assert signed_payload["data"] == "Data payload 123"
    assert "signature" in signed_payload
    assert signed_payload["agent_id"] == "crypto_agent"

    assert handler.verify_output(signed_payload) is True
    assert handler.verify_tool_response(signed_payload) is True


def test_verify_output_json_string() -> None:
    handler = NTICallbackHandler(agent_id="crypto_agent")
    signed_payload = handler.sign_output("Data payload 123")
    json_str = json.dumps(signed_payload)

    assert handler.verify_output(json_str) is True


def test_tampered_output_blocked() -> None:
    handler = NTICallbackHandler(agent_id="crypto_agent")
    signed_payload = handler.sign_output("Data payload 123")

    tampered_payload = dict(signed_payload, data="Data payload TAMPERED")
    assert handler.verify_output(tampered_payload) is False


def test_unsigned_output_blocked() -> None:
    handler = NTICallbackHandler(agent_id="crypto_agent")
    unsigned_payloads = [
        "Plain text response",
        {"data": "No signature present"},
        {"signature": "1234"},
        12345,
        None,
    ]

    for payload in unsigned_payloads:
        assert handler.verify_output(payload) is False


def test_invalid_json_string_verify() -> None:
    handler = NTICallbackHandler(agent_id="crypto_agent")
    assert handler.verify_output("invalid json {{{") is False


def test_on_tool_end_with_verify_responses_enabled() -> None:
    handler = NTICallbackHandler(
        agent_id="strict_crypto_agent",
        strict=True,
        verify_tool_responses=True,
    )

    valid_signed = handler.sign_output("Valid tool response")
    handler.on_tool_end(valid_signed)

    with pytest.raises(PermissionError, match="Unsigned or tampered tool response"):
        handler.on_tool_end("Unsigned raw text response")

    tampered = dict(valid_signed, data="Tampered content")
    with pytest.raises(PermissionError, match="Unsigned or tampered tool response"):
        handler.on_tool_end(tampered)


# --- cross-agent verification (regression: 0.1.4 verified against its own key) ---


def test_peer_payload_verifies_when_key_is_trusted() -> None:
    alice = NTICallbackHandler(agent_id="alice")
    bob = NTICallbackHandler(agent_id="bob", trusted_keys=[alice.public_key_hex()])

    payload = alice.sign_output("peer data")

    assert bob.verify_output(payload) is True
    assert bob.verify_tool_response(payload) is True


def test_peer_payload_verifies_with_explicit_key() -> None:
    alice = NTICallbackHandler(agent_id="alice")
    bob = NTICallbackHandler(agent_id="bob")

    payload = alice.sign_output("peer data")

    assert bob.verify_output(payload) is False
    assert bob.verify_output(payload, public_key=alice.public_key_hex()) is True


def test_untrusted_signer_is_rejected() -> None:
    alice = NTICallbackHandler(agent_id="alice")
    bob = NTICallbackHandler(agent_id="bob")

    assert bob.verify_output(alice.sign_output("forged")) is False


def test_agent_id_is_bound_to_the_signature() -> None:
    alice = NTICallbackHandler(agent_id="alice")
    payload = alice.sign_output("data")

    reattributed = dict(payload, agent_id="mallory")

    assert alice.verify_output(payload) is True
    assert alice.verify_output(reattributed) is False


def test_tampered_peer_payload_is_rejected() -> None:
    alice = NTICallbackHandler(agent_id="alice")
    bob = NTICallbackHandler(agent_id="bob", trusted_keys=[alice.public_key_hex()])

    tampered = dict(alice.sign_output("data"), data="TAMPERED")

    assert bob.verify_output(tampered) is False
