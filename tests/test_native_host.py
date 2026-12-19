import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import pytest


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from native_host.src.audit_logger import AuditLogger
from native_host.src.certificate_store import CertificateStore, PrivateSigningKey
from native_host.src.confirmation_dialog import (
    ConfirmationDecision,
    build_preview_text,
)
from native_host.src.request_dispatcher import RequestDispatcher


TEST_ORIGIN = "http://localhost:8000"
TEST_PIN = "1234"


def _build_certificate(
    subject_cn: str,
    issuer_name: x509.Name,
    public_key: Any,
    signing_key: PrivateSigningKey,
    is_ca: bool,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])

    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None),
            critical=True,
        )
        .sign(signing_key, hashes.SHA256())
    )


def _write_pkcs12_bundle(
    directory: Path,
    stem: str,
    common_name: str,
    private_key: PrivateSigningKey,
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
) -> None:
    subscriber_cert = _build_certificate(
        subject_cn=common_name,
        issuer_name=ca_cert.subject,
        public_key=private_key.public_key(),
        signing_key=ca_key,
        is_ca=False,
    )
    p12_bytes = pkcs12.serialize_key_and_certificates(
        name=stem.encode("utf-8"),
        key=private_key,
        cert=subscriber_cert,
        cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(
            TEST_PIN.encode("utf-8")
        ),
    )
    (directory / f"{stem}.p12").write_bytes(p12_bytes)
    (directory / f"{stem}.pem").write_bytes(
        subscriber_cert.public_bytes(serialization.Encoding.PEM)
    )


@pytest.fixture()
def host_env(tmp_path: Path) -> tuple[CertificateStore, Path]:
    certs_dir = tmp_path / "certificates"
    certs_dir.mkdir()

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")]
    )
    ca_cert = _build_certificate(
        subject_cn="Test Root CA",
        issuer_name=ca_name,
        public_key=ca_key.public_key(),
        signing_key=ca_key,
        is_ca=True,
    )
    (certs_dir / "test_root_ca.pem").write_bytes(
        ca_cert.public_bytes(serialization.Encoding.PEM)
    )

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write_pkcs12_bundle(
        certs_dir,
        "signer_rsa",
        "Test Signer RSA",
        rsa_key,
        ca_key,
        ca_cert,
    )

    ec_key = ec.generate_private_key(ec.SECP256R1())
    _write_pkcs12_bundle(
        certs_dir,
        "signer_ecdsa",
        "Test Signer ECDSA",
        ec_key,
        ca_key,
        ca_cert,
    )

    log_path = tmp_path / "logs" / "operations.log"
    return CertificateStore(certs_dir), log_path


def _make_request(
    request_id: str,
    command: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    return {
        "protocolVersion": "1.0",
        "requestId": request_id,
        "command": command,
        "origin": TEST_ORIGIN,
        "payload": payload,
    }


def test_list_certificates_without_pin(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    dispatcher = RequestDispatcher(store, AuditLogger(log_path))

    response = dispatcher.dispatch_raw_message(
        _make_request("req-list-1", "LIST_CERTIFICATES", {})
    )

    assert response.status == "SUCCESS"
    assert response.result is not None
    algorithms = {c["keyAlgorithm"] for c in response.result["certificates"]}
    assert algorithms == {"RSA-2048", "ECDSA-secp256r1"}


def test_sign_and_verify_document_rsa_and_ecdsa(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    dispatcher = RequestDispatcher(
        store,
        AuditLogger(log_path),
        confirmation_callback=lambda _ctx: ConfirmationDecision(True, TEST_PIN),
    )
    document_b64 = base64.b64encode(
        "Заявка №105: Подтверждение операции".encode("utf-8")
    ).decode("ascii")

    for summary in store.list_certificates():
        sign_resp = dispatcher.dispatch_raw_message(
            _make_request(
                "req-sign-doc",
                "SIGN_PAYLOAD",
                {
                    "thumbprint": summary.thumbprint,
                    "payloadMode": "DOCUMENT",
                    "data": document_b64,
                    "documentName": "order_105.txt",
                },
            )
        )
        assert sign_resp.status == "SUCCESS"
        assert sign_resp.result is not None

        verify_resp = dispatcher.dispatch_raw_message(
            _make_request(
                "req-verify-doc",
                "VERIFY_SIGNATURE",
                {
                    "payloadMode": "DOCUMENT",
                    "data": document_b64,
                    "signatureBase64": sign_resp.result["signatureBase64"],
                },
            )
        )
        assert verify_resp.status == "SUCCESS"
        assert verify_resp.result is not None
        assert verify_resp.result["isValid"] is True
        assert verify_resp.result["signerThumbprint"] == summary.thumbprint


def test_sign_and_verify_sha256_hash_for_large_document(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    dispatcher = RequestDispatcher(
        store,
        AuditLogger(log_path),
        confirmation_callback=lambda _ctx: ConfirmationDecision(True, TEST_PIN),
    )
    large_content = b"B" * 600_000
    digest_hex = hashlib.sha256(large_content).hexdigest()
    thumbprint = store.list_certificates()[0].thumbprint

    preview = build_preview_text("SHA256_HASH", bytes.fromhex(digest_hex))
    assert "SHA-256" in preview

    sign_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-sign-hash",
            "SIGN_PAYLOAD",
            {
                "thumbprint": thumbprint,
                "payloadMode": "SHA256_HASH",
                "data": digest_hex,
                "documentName": "archive_600kb.bin",
            },
        )
    )
    assert sign_resp.status == "SUCCESS"
    assert sign_resp.result is not None

    verify_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-verify-hash",
            "VERIFY_SIGNATURE",
            {
                "payloadMode": "SHA256_HASH",
                "data": digest_hex,
                "signatureBase64": sign_resp.result["signatureBase64"],
            },
        )
    )
    assert verify_resp.status == "SUCCESS"
    assert verify_resp.result is not None
    assert verify_resp.result["isValid"] is True


def test_verify_detects_tampered_document(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    dispatcher = RequestDispatcher(
        store,
        AuditLogger(log_path),
        confirmation_callback=lambda _ctx: ConfirmationDecision(True, TEST_PIN),
    )
    original_b64 = base64.b64encode(b"Amount: 1000 RUB").decode("ascii")
    tampered_b64 = base64.b64encode(b"Amount: 9000 RUB").decode("ascii")
    thumbprint = store.list_certificates()[0].thumbprint

    sign_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-sign-orig",
            "SIGN_PAYLOAD",
            {
                "thumbprint": thumbprint,
                "payloadMode": "DOCUMENT",
                "data": original_b64,
            },
        )
    )
    assert sign_resp.result is not None

    verify_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-verify-tampered",
            "VERIFY_SIGNATURE",
            {
                "payloadMode": "DOCUMENT",
                "data": tampered_b64,
                "signatureBase64": sign_resp.result["signatureBase64"],
            },
        )
    )
    assert verify_resp.status == "SUCCESS"
    assert verify_resp.result is not None
    assert verify_resp.result["isValid"] is False
    assert verify_resp.result["errorReason"] == "Document digest mismatch"


def test_wrong_pin_rejected_without_leaking_secrets_in_audit_log(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    wrong_pin = "wrong-secret-pin-9999"
    secret_document = "Confidential payload text"
    dispatcher = RequestDispatcher(
        store,
        AuditLogger(log_path),
        confirmation_callback=lambda _ctx: ConfirmationDecision(True, wrong_pin),
    )
    thumbprint = store.list_certificates()[0].thumbprint

    response = dispatcher.dispatch_raw_message(
        _make_request(
            "req-bad-pin",
            "SIGN_PAYLOAD",
            {
                "thumbprint": thumbprint,
                "payloadMode": "DOCUMENT",
                "data": base64.b64encode(secret_document.encode("utf-8")).decode("ascii"),
            },
        )
    )

    assert response.status == "ERROR"
    assert response.error_code == "AUTHENTICATION_FAILED"

    log_contents = log_path.read_text(encoding="utf-8")
    assert "AUTHENTICATION_FAILED" in log_contents
    assert wrong_pin not in log_contents
    assert secret_document not in log_contents


def test_user_cancellation_and_oversized_payload_errors(
    host_env: tuple[CertificateStore, Path],
) -> None:
    store, log_path = host_env
    dispatcher = RequestDispatcher(
        store,
        AuditLogger(log_path),
        confirmation_callback=lambda _ctx: ConfirmationDecision(is_confirmed=False),
    )
    thumbprint = store.list_certificates()[0].thumbprint

    cancel_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-cancel",
            "SIGN_PAYLOAD",
            {
                "thumbprint": thumbprint,
                "payloadMode": "DOCUMENT",
                "data": base64.b64encode(b"Short text").decode("ascii"),
            },
        )
    )
    assert cancel_resp.status == "ERROR"
    assert cancel_resp.error_code == "USER_CANCELLED"

    oversized_b64 = base64.b64encode(b"X" * 530_000).decode("ascii")
    large_resp = dispatcher.dispatch_raw_message(
        _make_request(
            "req-too-large",
            "SIGN_PAYLOAD",
            {
                "thumbprint": thumbprint,
                "payloadMode": "DOCUMENT",
                "data": oversized_b64,
            },
        )
    )
    assert large_resp.status == "ERROR"
    assert large_resp.error_code == "PAYLOAD_TOO_LARGE"


def test_stdio_host_process_roundtrip() -> None:
    raw_json = json.dumps(
        _make_request("req-stdio-1", "LIST_CERTIFICATES", {})
    ).encode("utf-8")
    framed_input = struct.pack("=I", len(raw_json)) + raw_json

    completed = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "native_host" / "host_main.py")],
        input=framed_input,
        capture_output=True,
        check=True,
    )

    response_length = struct.unpack("=I", completed.stdout[:4])[0]
    response_body = json.loads(
        completed.stdout[4 : 4 + response_length].decode("utf-8")
    )
    assert response_body["requestId"] == "req-stdio-1"
    assert response_body["status"] == "SUCCESS"