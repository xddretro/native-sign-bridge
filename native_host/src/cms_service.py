import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any

from asn1crypto import cms
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from native_host.src.certificate_store import (
    UnlockedSigningCredentials,
    compute_certificate_thumbprint,
    detect_key_algorithm,
    extract_common_name,
)


MAX_DIRECT_DOCUMENT_BYTES = 524_288
SHA256_HEX_LENGTH = 64
PAYLOAD_MODE_DOCUMENT = "DOCUMENT"
PAYLOAD_MODE_SHA256_HASH = "SHA256_HASH"


class PayloadTooLargeError(ValueError):
    pass


@dataclass(frozen=True)
class CmsSignatureResult:
    signature_base64: str
    payload_mode: str
    sha256_hex: str
    signer_thumbprint: str
    signer_common_name: str
    signature_algorithm: str

    def to_dictionary(self) -> dict[str, Any]:
        return {
            "signatureFormat": "CMS_PKCS7_DETACHED_DER",
            "signatureBase64": self.signature_base64,
            "payloadMode": self.payload_mode,
            "sha256Hex": self.sha256_hex,
            "signerThumbprint": self.signer_thumbprint,
            "signerCommonName": self.signer_common_name,
            "signatureAlgorithm": self.signature_algorithm,
        }


@dataclass(frozen=True)
class CmsVerificationResult:
    is_valid: bool
    signer_common_name: str | None = None
    signer_thumbprint: str | None = None
    error_reason: str | None = None

    def to_dictionary(self) -> dict[str, Any]:
        return {
            "isValid": self.is_valid,
            "signerCommonName": self.signer_common_name,
            "signerThumbprint": self.signer_thumbprint,
            "errorReason": self.error_reason,
        }


def decode_document_base64(content_base64: str) -> bytes:
    if not isinstance(content_base64, str) or not content_base64.strip():
        raise ValueError("Document Base64 payload must not be empty")

    document_bytes = base64.b64decode(content_base64, validate=True)

    if len(document_bytes) == 0:
        raise ValueError("Decoded document payload must not be empty")

    if len(document_bytes) > MAX_DIRECT_DOCUMENT_BYTES:
        raise PayloadTooLargeError("Document exceeds 512 KB direct signing limit")

    return document_bytes


def decode_sha256_hex(sha256_hex: str) -> bytes:
    if not isinstance(sha256_hex, str):
        raise ValueError("SHA-256 hash must be a hexadecimal string")

    normalized_hex = sha256_hex.strip().lower()

    if len(normalized_hex) != SHA256_HEX_LENGTH:
        raise ValueError("SHA-256 hash must contain exactly 64 hex characters")

    return bytes.fromhex(normalized_hex)


def resolve_target_bytes(payload_mode: str, raw_data: str) -> tuple[bytes, str]:
    if payload_mode == PAYLOAD_MODE_DOCUMENT:
        document_bytes = decode_document_base64(raw_data)
        digest_hex = hashlib.sha256(document_bytes).hexdigest()
        return document_bytes, digest_hex

    if payload_mode == PAYLOAD_MODE_SHA256_HASH:
        digest_bytes = decode_sha256_hex(raw_data)
        return digest_bytes, digest_bytes.hex()

    raise ValueError(f"Unsupported payload mode: {payload_mode}")


def sign_payload(
    credentials: UnlockedSigningCredentials,
    payload_mode: str,
    raw_data: str,
) -> CmsSignatureResult:
    target_bytes, sha256_hex = resolve_target_bytes(payload_mode, raw_data)

    builder = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(target_bytes)
        .add_signer(
            credentials.certificate,
            credentials.private_key,
            hashes.SHA256(),
        )
    )

    for extra_certificate in credentials.additional_certificates:
        builder = builder.add_certificate(extra_certificate)

    signing_options = [
        pkcs7.PKCS7Options.DetachedSignature,
        pkcs7.PKCS7Options.Binary,
    ]
    signature_der = builder.sign(serialization.Encoding.DER, signing_options)
    signature_base64 = base64.b64encode(signature_der).decode("ascii")

    return CmsSignatureResult(
        signature_base64=signature_base64,
        payload_mode=payload_mode,
        sha256_hex=sha256_hex,
        signer_thumbprint=compute_certificate_thumbprint(credentials.certificate),
        signer_common_name=extract_common_name(credentials.certificate.subject),
        signature_algorithm=f"{detect_key_algorithm(credentials.certificate)}-SHA256",
    )


def _extract_embedded_certificates(
    signed_data: cms.SignedData,
) -> list[x509.Certificate]:
    certificate_set = signed_data["certificates"]

    if certificate_set.native is None:
        return []

    certificates: list[x509.Certificate] = []

    for choice in certificate_set:
        if choice.name == "certificate":
            certificate_der = choice.chosen.dump()
            certificates.append(x509.load_der_x509_certificate(certificate_der))

    return certificates


def _find_signer_certificate(
    signer_info: cms.SignerInfo,
    certificates: list[x509.Certificate],
) -> x509.Certificate | None:
    identifier = signer_info["sid"]

    if identifier.name == "issuer_and_serial_number":
        expected_serial = identifier.chosen["serial_number"].native

        for certificate in certificates:
            if certificate.serial_number == expected_serial:
                return certificate

    if len(certificates) == 1:
        return certificates[0]

    return None


def _is_issued_by_authority(
    signer_certificate: x509.Certificate,
    authority_certificate: x509.Certificate,
) -> bool:
    try:
        signer_certificate.verify_directly_issued_by(authority_certificate)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _validate_certificate_chain(
    signer_certificate: x509.Certificate,
    trusted_authorities: list[x509.Certificate],
) -> str | None:
    current_time = datetime.now(timezone.utc)
    is_within_validity = (
        signer_certificate.not_valid_before_utc
        <= current_time
        <= signer_certificate.not_valid_after_utc
    )

    if not is_within_validity:
        return "Signer certificate is expired or not yet valid"

    if not trusted_authorities:
        return "No trusted CA certificates available"

    for authority_certificate in trusted_authorities:
        if _is_issued_by_authority(signer_certificate, authority_certificate):
            return None

    return "Signer certificate is not issued by a trusted CA"


def _extract_message_digest_attribute(
    signed_attributes: cms.CMSAttributes,
) -> bytes | None:
    for attribute in signed_attributes:
        if attribute["type"].native == "message_digest":
            return bytes(attribute["values"][0].native)

    return None


def _verify_cryptographic_signature(
    signer_certificate: x509.Certificate,
    signed_attributes: cms.CMSAttributes,
    signature_bytes: bytes,
) -> bool:
    raw_attributes_der = signed_attributes.dump()
    attributes_set_der = b"\x31" + raw_attributes_der[1:]
    public_key = signer_certificate.public_key()

    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature_bytes,
                attributes_set_der,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True

        if isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                signature_bytes,
                attributes_set_der,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
    except InvalidSignature:
        return False

    return False


def _verify_cms_der_bytes(
    target_bytes: bytes,
    signature_der: bytes,
    trusted_authorities: list[x509.Certificate],
) -> CmsVerificationResult:
    content_info = cms.ContentInfo.load(signature_der)

    if content_info["content_type"].native != "signed_data":
        return CmsVerificationResult(False, error_reason="Invalid CMS ContentInfo type")

    signed_data = content_info["content"]

    if len(signed_data["signer_infos"]) == 0:
        return CmsVerificationResult(False, error_reason="No SignerInfo in CMS")

    signer_info = signed_data["signer_infos"][0]
    certificates = _extract_embedded_certificates(signed_data)
    signer_certificate = _find_signer_certificate(signer_info, certificates)

    if signer_certificate is None:
        return CmsVerificationResult(False, error_reason="Signer certificate missing")

    chain_error = _validate_certificate_chain(signer_certificate, trusted_authorities)

    if chain_error is not None:
        return CmsVerificationResult(False, error_reason=chain_error)

    if signer_info["digest_algorithm"]["algorithm"].native != "sha256":
        return CmsVerificationResult(False, error_reason="Unsupported digest algorithm")

    signed_attributes = signer_info["signed_attrs"]

    if signed_attributes.native is None:
        return CmsVerificationResult(False, error_reason="Missing signed attributes")

    embedded_digest = _extract_message_digest_attribute(signed_attributes)
    computed_digest = hashlib.sha256(target_bytes).digest()

    if embedded_digest is None or not hmac.compare_digest(
        embedded_digest,
        computed_digest,
    ):
        return CmsVerificationResult(False, error_reason="Document digest mismatch")

    signature_bytes = bytes(signer_info["signature"].native)

    if not _verify_cryptographic_signature(
        signer_certificate,
        signed_attributes,
        signature_bytes,
    ):
        return CmsVerificationResult(False, error_reason="Invalid digital signature")

    return CmsVerificationResult(
        is_valid=True,
        signer_common_name=extract_common_name(signer_certificate.subject),
        signer_thumbprint=compute_certificate_thumbprint(signer_certificate),
    )


def verify_detached_cms_signature(
    target_bytes: bytes,
    signature_base64: str,
    trusted_authorities: list[x509.Certificate],
) -> CmsVerificationResult:
    try:
        signature_der = base64.b64decode(signature_base64, validate=True)
        return _verify_cms_der_bytes(
            target_bytes,
            signature_der,
            trusted_authorities,
        )
    except (ValueError, TypeError, KeyError, IndexError) as error:
        return CmsVerificationResult(
            is_valid=False,
            error_reason=f"Malformed CMS signature: {error}",
        )