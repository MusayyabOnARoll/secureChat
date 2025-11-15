"""Issue server/client cert signed by Root CA (SAN=DNSName(CN))."""

import os
import sys
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def load_ca_files(ca_key_path="ca_key.pem", ca_cert_path="ca_cert.pem"):
    """Load CA private key and certificate from PEM files."""
    
    # Load CA private key
    with open(ca_key_path, "rb") as f:
        ca_private_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
        )
    
    # Load CA certificate
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    
    return ca_private_key, ca_cert


def generate_certificate(common_name, cert_type="client", ca_private_key=None, ca_cert=None):
    """Generate a client or server certificate signed by the CA."""
    
    # Generate RSA private key for the certificate
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    
    # Create certificate subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"SecureChat {cert_type.title()}"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # Create certificate builder
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)  # 1 year validity
    ).add_extension(
        x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
        critical=False,
    ).add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()),
        critical=False,
    )
    
    # Add appropriate extensions based on certificate type
    if cert_type == "server":
        # Server certificate extensions
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        ).add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=True,
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(common_name),
            ]),
            critical=False,
        )
    else:  # client certificate
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        ).add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=True,
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(common_name),
            ]),
            critical=False,
        )
    
    # Sign the certificate with CA private key
    cert = builder.sign(ca_private_key, hashes.SHA256())
    
    return private_key, cert


def save_certificate_files(private_key, cert, common_name, cert_type="client"):
    """Save certificate private key and certificate to PEM files."""
    
    key_filename = f"{common_name}_{cert_type}_key.pem"
    cert_filename = f"{common_name}_{cert_type}_cert.pem"
    
    # Save private key
    with open(key_filename, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Save certificate
    with open(cert_filename, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print(f"{cert_type.title()} private key saved to: {key_filename}")
    print(f"{cert_type.title()} certificate saved to: {cert_filename}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python gen_cert.py <common_name> <cert_type>")
        print("  common_name: The Common Name for the certificate (e.g., 'localhost', 'client1')")
        print("  cert_type: Either 'client' or 'server'")
        sys.exit(1)
    
    common_name = sys.argv[1]
    cert_type = sys.argv[2].lower()
    
    if cert_type not in ["client", "server"]:
        print("Error: cert_type must be either 'client' or 'server'")
        sys.exit(1)
    
    # Check if CA files exist
    if not os.path.exists("ca_key.pem") or not os.path.exists("ca_cert.pem"):
        print("Error: CA files not found. Please run gen_ca.py first to generate the root CA.")
        sys.exit(1)
    
    print(f"Generating {cert_type} certificate for {common_name}...")
    
    # Load CA files
    ca_private_key, ca_cert = load_ca_files()
    
    # Generate certificate
    private_key, cert = generate_certificate(common_name, cert_type, ca_private_key, ca_cert)
    
    # Save certificate files
    save_certificate_files(private_key, cert, common_name, cert_type)
    
    print(f"{cert_type.title()} certificate generation complete!")
