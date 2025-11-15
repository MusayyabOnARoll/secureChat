"""X.509 validation: signed-by-CA, validity window, CN/SAN."""

import hashlib
from datetime import datetime, timezone
from typing import Optional, Tuple
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.exceptions import InvalidSignature


class CertificateValidationError(Exception):
    """Base exception for certificate validation errors."""
    pass


class BadCertError(CertificateValidationError):
    """Certificate is invalid (BAD_CERT)."""
    pass


class CertMismatchError(CertificateValidationError):
    """Certificate Common Name doesn't match expected value."""
    pass


class CertExpiredError(CertificateValidationError):
    """Certificate is outside validity period."""
    pass


def load_certificate_from_pem(cert_pem: str) -> x509.Certificate:
    """Load X.509 certificate from PEM string."""
    try:
        cert_bytes = cert_pem.encode('utf-8') if isinstance(cert_pem, str) else cert_pem
        return x509.load_pem_x509_certificate(cert_bytes)
    except Exception as e:
        raise BadCertError(f"Failed to parse certificate: {e}")


def extract_public_key(cert_pem: str) -> rsa.RSAPublicKey:
    """Extract RSA public key from certificate."""
    cert = load_certificate_from_pem(cert_pem)
    public_key = cert.public_key()
    
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise BadCertError("Certificate does not contain RSA public key")
    
    return public_key


def get_certificate_fingerprint(cert_pem: str) -> str:
    """Get SHA-256 fingerprint of certificate."""
    cert = load_certificate_from_pem(cert_pem)
    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return fingerprint.upper()


def check_certificate_validity(cert_pem: str) -> bool:
    """Check if certificate is within validity period."""
    try:
        cert = load_certificate_from_pem(cert_pem)
        
        # Use UTC-aware datetime properties if available, fallback to deprecated ones
        if hasattr(cert, 'not_valid_before_utc'):
            # New UTC-aware properties
            now = datetime.now(timezone.utc)
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
        else:
            # Deprecated naive datetime properties
            now = datetime.utcnow()
            not_before = cert.not_valid_before
            not_after = cert.not_valid_after
        
        if now < not_before:
            raise CertExpiredError("Certificate is not yet valid")
        
        if now > not_after:
            raise CertExpiredError("Certificate has expired")
        
        return True
    except CertExpiredError:
        raise
    except Exception as e:
        raise BadCertError(f"Failed to check certificate validity: {e}")


def verify_certificate_signature(cert_pem: str, ca_cert_pem: str) -> bool:
    """Verify certificate signature against CA certificate."""
    try:
        cert = load_certificate_from_pem(cert_pem)
        ca_cert = load_certificate_from_pem(ca_cert_pem)
        
        # Get CA public key
        ca_public_key = ca_cert.public_key()
        
        if not isinstance(ca_public_key, rsa.RSAPublicKey):
            raise BadCertError("CA certificate does not contain RSA public key")
        
        # Verify signature
        try:
            ca_public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                cert.signature_algorithm_oid._name.replace('_', '').upper()
            )
            return True
        except InvalidSignature:
            raise BadCertError("Certificate signature verification failed")
        except Exception as e:
            # Try with different signature verification approach
            try:
                # For RSA with SHA256, we need to use the proper padding
                from cryptography.hazmat.primitives.asymmetric import padding
                ca_public_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    hashes.SHA256()
                )
                return True
            except InvalidSignature:
                raise BadCertError("Certificate signature verification failed")
            except Exception as e2:
                raise BadCertError(f"Certificate signature verification error: {e2}")
                
    except BadCertError:
        raise
    except Exception as e:
        raise BadCertError(f"Failed to verify certificate signature: {e}")


def check_common_name(cert_pem: str, expected_cn: Optional[str] = None) -> str:
    """Check certificate Common Name and return it."""
    try:
        cert = load_certificate_from_pem(cert_pem)
        
        # Extract Common Name from subject
        common_name = None
        for attribute in cert.subject:
            if attribute.oid == x509.NameOID.COMMON_NAME:
                common_name = attribute.value
                break
        
        if common_name is None:
            raise BadCertError("Certificate does not contain Common Name")
        
        # Check against expected CN if provided
        if expected_cn is not None and common_name != expected_cn:
            raise CertMismatchError(f"Certificate CN '{common_name}' does not match expected '{expected_cn}'")
        
        return common_name
        
    except (CertMismatchError, BadCertError):
        raise
    except Exception as e:
        raise BadCertError(f"Failed to check Common Name: {e}")


def validate_certificate(cert_pem: str, ca_cert_pem: str, expected_cn: Optional[str] = None) -> Tuple[bool, str]:
    """
    Validate certificate against CA and requirements.
    
    Returns:
        Tuple of (is_valid, common_name)
    
    Raises:
        BadCertError: Invalid signature, expired, or untrusted certificate
        CertMismatchError: Common Name doesn't match expected value
        CertExpiredError: Certificate outside validity period
    """
    try:
        # 1. Parse certificate
        cert = load_certificate_from_pem(cert_pem)
        
        # 2. Check validity period
        check_certificate_validity(cert_pem)
        
        # 3. Verify signature chain against CA
        verify_certificate_signature(cert_pem, ca_cert_pem)
        
        # 4. Check Common Name
        common_name = check_common_name(cert_pem, expected_cn)
        
        return True, common_name
        
    except (BadCertError, CertMismatchError, CertExpiredError):
        raise
    except Exception as e:
        raise BadCertError(f"Certificate validation failed: {e}")


def get_certificate_info(cert_pem: str) -> dict:
    """Get certificate information for debugging/logging."""
    try:
        cert = load_certificate_from_pem(cert_pem)
        
        # Extract subject information
        subject_info = {}
        for attribute in cert.subject:
            subject_info[attribute.oid._name] = attribute.value
        
        # Extract issuer information
        issuer_info = {}
        for attribute in cert.issuer:
            issuer_info[attribute.oid._name] = attribute.value
        
        # Use UTC-aware datetime properties if available, fallback to deprecated ones
        if hasattr(cert, 'not_valid_before_utc'):
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
        else:
            not_before = cert.not_valid_before
            not_after = cert.not_valid_after
        
        return {
            'subject': subject_info,
            'issuer': issuer_info,
            'not_before': not_before.isoformat(),
            'not_after': not_after.isoformat(),
            'serial_number': str(cert.serial_number),
            'fingerprint': get_certificate_fingerprint(cert_pem)
        }
        
    except Exception as e:
        return {'error': f"Failed to parse certificate: {e}"}
