from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


PrivateSigningKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


class CertificateNotFoundError(LookupError):
    pass


class ContainerAuthenticationError(PermissionError):
    pass


@dataclass(frozen=True)
class CertificateSummary:
    thumbprint: str
    subject_common_name: str
    issuer_common_name: str
    key_algorithm: str
    valid_from: str
    valid_until: str
    container_filename: str
    is_valid_now: bool

    def to_dictionary(self) -> dict[str, Any]:
        return {
            "thumbprint": self.thumbprint,
            "subjectCommonName": self.subject_common_name,
            "issuerCommonName": self.issuer_common_name,
            "keyAlgorithm": self.key_algorithm,
            "validFrom": self.valid_from,
            "validUntil": self.valid_until,
            "isValidNow": self.is_valid_now,
        }


@dataclass(frozen=True)
class UnlockedSigningCredentials:
    private_key: PrivateSigningKey
    certificate: x509.Certificate
    additional_certificates: list[x509.Certificate]


def compute_certificate_thumbprint(certificate: x509.Certificate) -> str:
    return certificate.fingerprint(hashes.SHA256()).hex()


def extract_common_name(name: x509.Name) -> str:
    attributes = name.get_attributes_for_oid(NameOID.COMMON_NAME)

    if attributes:
        return str(attributes[0].value)

    return name.rfc4514_string()


def detect_key_algorithm(certificate: x509.Certificate) -> str:
    public_key = certificate.public_key()

    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}"

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{public_key.curve.name}"

    return "UNKNOWN"


def build_certificate_summary(
    certificate: x509.Certificate,
    container_filename: str,
) -> CertificateSummary:
    current_time = datetime.now(timezone.utc)
    valid_from = certificate.not_valid_before_utc
    valid_until = certificate.not_valid_after_utc
    is_valid_now = valid_from <= current_time <= valid_until

    return CertificateSummary(
        thumbprint=compute_certificate_thumbprint(certificate),
        subject_common_name=extract_common_name(certificate.subject),
        issuer_common_name=extract_common_name(certificate.issuer),
        key_algorithm=detect_key_algorithm(certificate),
        valid_from=valid_from.isoformat(),
        valid_until=valid_until.isoformat(),
        container_filename=container_filename,
        is_valid_now=is_valid_now,
    )


class CertificateStore:
    def __init__(self, certificates_directory: Path) -> None:
        self._directory = certificates_directory

    def list_certificates(self) -> list[CertificateSummary]:
        if not self._directory.exists():
            return []

        summaries: list[CertificateSummary] = []

        for container_path in sorted(self._directory.glob("*.p12")):
            public_certificate_path = container_path.with_suffix(".pem")

            if not public_certificate_path.is_file():
                continue

            certificate = x509.load_pem_x509_certificate(
                public_certificate_path.read_bytes()
            )
            summaries.append(
                build_certificate_summary(certificate, container_path.name)
            )

        return summaries

    def find_certificate(self, thumbprint: str) -> CertificateSummary:
        normalized_thumbprint = thumbprint.strip().lower()

        for summary in self.list_certificates():
            if summary.thumbprint == normalized_thumbprint:
                return summary

        raise CertificateNotFoundError(
            f"Certificate with thumbprint '{thumbprint}' was not found"
        )

    def unlock_credentials(
        self,
        thumbprint: str,
        pin_code: str,
    ) -> UnlockedSigningCredentials:
        summary = self.find_certificate(thumbprint)

        if not pin_code:
            raise ContainerAuthenticationError("PIN code must not be empty")

        container_path = self._directory / summary.container_filename

        try:
            private_key, certificate, additional = pkcs12.load_key_and_certificates(
                container_path.read_bytes(),
                pin_code.encode("utf-8"),
            )
        except ValueError as error:
            raise ContainerAuthenticationError(
                "Invalid PIN code for PKCS12 container"
            ) from error

        if certificate is None or not isinstance(
            private_key,
            (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey),
        ):
            raise ValueError("Unsupported key or missing certificate in PKCS12")

        if compute_certificate_thumbprint(certificate) != summary.thumbprint:
            raise ValueError("Container certificate thumbprint mismatch")

        intermediate_certificates = [
            extra for extra in (additional or []) if extra.issuer != extra.subject
        ]

        return UnlockedSigningCredentials(
            private_key=private_key,
            certificate=certificate,
            additional_certificates=intermediate_certificates,
        )

    def load_trusted_ca_certificates(self) -> list[x509.Certificate]:
        if not self._directory.exists():
            return []

        authority_certificates: list[x509.Certificate] = []

        for authority_path in sorted(self._directory.glob("*_ca.pem")):
            certificate = x509.load_pem_x509_certificate(
                authority_path.read_bytes()
            )
            authority_certificates.append(certificate)

        return authority_certificates