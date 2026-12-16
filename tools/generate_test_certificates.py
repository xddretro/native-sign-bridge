from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID


PrivateSigningKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
PublicVerificationKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey


@dataclass(frozen=True)
class SubscriberProfile:
    common_name: str
    organization_name: str
    pin_code: str
    output_filename: str


def build_x509_name(common_name: str, organization_name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization_name),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def create_validity_builder(
    subject_name: x509.Name,
    issuer_name: x509.Name,
    public_key: PublicVerificationKey,
) -> x509.CertificateBuilder:
    issued_at = datetime.now(timezone.utc)
    expires_at = issued_at + timedelta(days=365)

    return (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued_at)
        .not_valid_after(expires_at)
    )


def create_demo_root_ca() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    ca_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = build_x509_name(
        "Native Sign Bridge Demo Root CA",
        "Native Sign Bridge Prototype",
    )
    key_usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )

    builder = create_validity_builder(ca_name, ca_name, ca_private_key.public_key())
    builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    builder = builder.add_extension(key_usage, critical=True)
    ca_certificate = builder.sign(private_key=ca_private_key, algorithm=hashes.SHA256())

    return ca_private_key, ca_certificate


def issue_subscriber_certificate(
    profile: SubscriberProfile,
    subscriber_private_key: PrivateSigningKey,
    ca_bundle: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> x509.Certificate:
    ca_private_key, ca_certificate = ca_bundle
    subject_name = build_x509_name(profile.common_name, profile.organization_name)
    key_usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=True,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )

    builder = create_validity_builder(
        subject_name,
        ca_certificate.subject,
        subscriber_private_key.public_key(),
    )
    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    builder = builder.add_extension(key_usage, critical=True)

    return builder.sign(private_key=ca_private_key, algorithm=hashes.SHA256())


def export_subscriber_pkcs12(
    profile: SubscriberProfile,
    private_key: PrivateSigningKey,
    ca_bundle: tuple[rsa.RSAPrivateKey, x509.Certificate],
    output_directory: Path,
) -> Path:
    _, ca_certificate = ca_bundle
    certificate = issue_subscriber_certificate(profile, private_key, ca_bundle)
    encryption = serialization.BestAvailableEncryption(profile.pin_code.encode("utf-8"))
    output_path = output_directory / profile.output_filename

    pkcs12_bytes = pkcs12.serialize_key_and_certificates(
        name=output_path.stem.encode("utf-8"),
        key=private_key,
        cert=certificate,
        cas=[ca_certificate],
        encryption_algorithm=encryption,
    )
    output_path.write_bytes(pkcs12_bytes)

    public_certificate_path = output_path.with_suffix(".pem")
    public_certificate_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    public_certificate_path.write_bytes(public_certificate_bytes)

    return output_path


def generate_all_demo_certificates(output_directory: Path) -> list[Path]:
    output_directory.mkdir(parents=True, exist_ok=True)
    ca_bundle = create_demo_root_ca()
    _, ca_certificate = ca_bundle

    root_ca_path = output_directory / "demo_root_ca.pem"
    root_ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))

    rsa_profile = SubscriberProfile(
        common_name="Komarov Daniil (Prototype RSA)",
        organization_name="KB-231 Study Prototype",
        pin_code="1234",
        output_filename="komarov_rsa2048.p12",
    )
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_path = export_subscriber_pkcs12(rsa_profile, rsa_key, ca_bundle, output_directory)

    ecdsa_profile = SubscriberProfile(
        common_name="Test Operator (Prototype ECDSA)",
        organization_name="KB-231 Study Prototype",
        pin_code="5678",
        output_filename="operator_ecdsa_p256.p12",
    )
    ecdsa_key = ec.generate_private_key(ec.SECP256R1())
    ecdsa_path = export_subscriber_pkcs12(ecdsa_profile, ecdsa_key, ca_bundle, output_directory)

    return [root_ca_path, rsa_path, ecdsa_path]


def main() -> None:
    project_root = Path(__file__).resolve().parent.parent
    certificates_directory = project_root / "certificates"
    generated_paths = generate_all_demo_certificates(certificates_directory)

    for generated_path in generated_paths:
        print(f"Generated: {generated_path}")


if __name__ == "__main__":
    main()