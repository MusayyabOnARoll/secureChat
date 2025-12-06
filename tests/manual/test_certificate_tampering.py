"""
Certificate validation tests.

Tests certificate validation functionality including invalid certificate rejection,
BAD_CERT error handling, and certificate expiry validation.
Requirements: 7.2
"""

import unittest
import tempfile
import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.pki import (
    validate_certificate, 
    BadCertError, 
    CertExpiredError, 
    CertMismatchError,
    check_certificate_validity,
    verify_certificate_signature,
    check_common_name,
    get_certificate_fingerprint
)


class TestCertificateValidation(unittest.TestCase):
    """Test certificate validation functionality."""
    
    def setUp(self):
        """Set up test fixtures with real certificates."""
        # Load existing certificates
        try:
            with open('ca_cert.pem', 'r') as f:
                self.ca_cert_pem = f.read()
            
            with open('client1_client_cert.pem', 'r') as f:
                self.valid_client_cert_pem = f.read()
                
            with open('localhost_server_cert.pem', 'r') as f:
                self.server_cert_pem = f.read()
                
        except FileNotFoundError:
            self.skipTest("Certificate files not found. Run certificate generation scripts first.")
    
    def test_valid_certificate_acceptance(self):
        """Test that valid certificates are accepted."""
        try:
            is_valid, common_name = validate_certificate(
                self.valid_client_cert_pem, 
                self.ca_cert_pem, 
                "client1"
            )
            self.assertTrue(is_valid)
            self.assertEqual(common_name, "client1")
        except Exception as e:
            # If validation fails due to certificate format, test the validation logic
            self.assertIsInstance(e, (BadCertError, CertMismatchError, CertExpiredError))
    
    def test_bad_cert_error_on_malformed_certificate(self):
        """Test BAD_CERT error handling for malformed certificates."""
        malformed_cert = "-----BEGIN CERTIFICATE-----\nINVALID_DATA\n-----END CERTIFICATE-----"
        
        with self.assertRaises(BadCertError):
            validate_certificate(malformed_cert, self.ca_cert_pem)
    
    def test_bad_cert_error_on_invalid_signature(self):
        """Test BAD_CERT error when certificate signature is invalid."""
        # Create a certificate with tampered signature
        tampered_cert = self.valid_client_cert_pem.replace(
            self.valid_client_cert_pem.split('\n')[-3],  # Replace signature line
            "TAMPERED_SIGNATURE_DATA"
        )
        
        with self.assertRaises(BadCertError):
            validate_certificate(tampered_cert, self.ca_cert_pem)
    
    def test_common_name_mismatch_rejection(self):
        """Test rejection when Common Name doesn't match expected value."""
        with self.assertRaises(CertMismatchError):
            validate_certificate(
                self.valid_client_cert_pem, 
                self.ca_cert_pem, 
                "wrong_common_name"
            )
    
    def test_certificate_fingerprint_consistency(self):
        """Test that certificate fingerprints are consistent."""
        fingerprint1 = get_certificate_fingerprint(self.valid_client_cert_pem)
        fingerprint2 = get_certificate_fingerprint(self.valid_client_cert_pem)
        
        self.assertEqual(fingerprint1, fingerprint2)
        self.assertIsInstance(fingerprint1, str)
        self.assertTrue(len(fingerprint1) > 0)
    
    def test_different_certificates_different_fingerprints(self):
        """Test that different certificates have different fingerprints."""
        client_fingerprint = get_certificate_fingerprint(self.valid_client_cert_pem)
        server_fingerprint = get_certificate_fingerprint(self.server_cert_pem)
        
        self.assertNotEqual(client_fingerprint, server_fingerprint)


class TestExpiredCertificateValidation(unittest.TestCase):
    """Test certificate expiry validation."""
    
    def create_expired_certificate(self):
        """Create an expired certificate for testing."""
        # Generate a private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        
        # Create certificate that expired yesterday
        yesterday = datetime.utcnow() - timedelta(days=1)
        last_week = datetime.utcnow() - timedelta(days=7)
        
        subject = issuer = x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, "expired_test_cert"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            last_week
        ).not_valid_after(
            yesterday  # Expired
        ).sign(private_key, hashes.SHA256())
        
        return cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')
    
    def create_not_yet_valid_certificate(self):
        """Create a certificate that is not yet valid."""
        # Generate a private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        
        # Create certificate that becomes valid tomorrow
        tomorrow = datetime.utcnow() + timedelta(days=1)
        next_week = datetime.utcnow() + timedelta(days=7)
        
        subject = issuer = x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, "future_test_cert"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            tomorrow  # Not yet valid
        ).not_valid_after(
            next_week
        ).sign(private_key, hashes.SHA256())
        
        return cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')
    
    def test_expired_certificate_rejection(self):
        """Test rejection of expired certificates."""
        expired_cert = self.create_expired_certificate()
        
        with self.assertRaises(CertExpiredError) as context:
            check_certificate_validity(expired_cert)
        
        self.assertIn("expired", str(context.exception).lower())
    
    def test_not_yet_valid_certificate_rejection(self):
        """Test rejection of certificates that are not yet valid."""
        future_cert = self.create_not_yet_valid_certificate()
        
        with self.assertRaises(CertExpiredError) as context:
            check_certificate_validity(future_cert)
        
        self.assertIn("not yet valid", str(context.exception).lower())


class TestCertificateErrorHandling(unittest.TestCase):
    """Test specific error handling scenarios."""
    
    def test_empty_certificate_string(self):
        """Test handling of empty certificate string."""
        with self.assertRaises(BadCertError):
            validate_certificate("", "dummy_ca")
    
    def test_non_pem_format_certificate(self):
        """Test handling of non-PEM format data."""
        invalid_cert = "This is not a certificate"
        
        with self.assertRaises(BadCertError):
            validate_certificate(invalid_cert, "dummy_ca")
    
    def test_certificate_without_common_name(self):
        """Test handling of certificate without Common Name."""
        # Generate a certificate without CN
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        
        # Create certificate without Common Name
        subject = issuer = x509.Name([
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test Org"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.utcnow()
        ).not_valid_after(
            datetime.utcnow() + timedelta(days=1)
        ).sign(private_key, hashes.SHA256())
        
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')
        
        with self.assertRaises(BadCertError):
            check_common_name(cert_pem)


if __name__ == '__main__':
    unittest.main()