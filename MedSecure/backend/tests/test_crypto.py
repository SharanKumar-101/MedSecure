
from nacl.signing import SigningKey

from app.core.crypto import (
    generate_keypair,
    sign_payload,
    verify_payload,
)


def sample_payload():
    return {
        "version": 1,
        "issuer_key_id": "DEMO-MFR-01",
        "unit_id": "RX-000123",
        "product_id": "MED-01",
        "batch_no": "B-2026-01",
        "expiry": "2027-12-31",
    }


def test_generate_keypair():
    private_key, public_key = generate_keypair()

    assert private_key is not None
    assert public_key is not None
    assert private_key.verify_key == public_key


def test_valid_signature_is_accepted():
    private_key, public_key = generate_keypair()

    signed = sign_payload(sample_payload(), private_key)

    assert "signature" in signed
    assert verify_payload(signed, public_key) is True


def test_tampered_payload_is_rejected():
    private_key, public_key = generate_keypair()

    signed = sign_payload(sample_payload(), private_key)

    signed["batch_no"] = "B-FAKE-999"

    assert verify_payload(signed, public_key) is False


def test_wrong_public_key_is_rejected():
    private_key, _ = generate_keypair()
    _, wrong_public_key = generate_keypair()

    signed = sign_payload(sample_payload(), private_key)

    assert verify_payload(signed, wrong_public_key) is False


def test_missing_signature_is_rejected():
    _, public_key = generate_keypair()

    payload = sample_payload()

    assert verify_payload(payload, public_key) is False


def test_malformed_signature_is_rejected():
    _, public_key = generate_keypair()

    payload = sample_payload()
    payload["signature"] = "not-a-valid-base64-signature!"

    assert verify_payload(payload, public_key) is False


def test_payload_cannot_be_signed_twice():
    private_key, _ = generate_keypair()

    signed = sign_payload(sample_payload(), private_key)

    try:
        sign_payload(signed, private_key)
        assert False, "Expected ValueError"
    except ValueError:
        pass
def test_modified_signature_is_rejected():
    private_key, public_key = generate_keypair()

    signed = sign_payload(sample_payload(), private_key)

    signed["signature"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="

    assert verify_payload(signed, public_key) is False
def test_non_mapping_payload_is_rejected():
    _, public_key = generate_keypair()

    assert verify_payload("not-a-payload", public_key) is False