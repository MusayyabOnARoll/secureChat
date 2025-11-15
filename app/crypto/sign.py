"""
RSA signing and verification module.
Implements RSA signatures with SHA-256 hashing and PKCS#1 v1.5 padding.
"""

import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


def sign_data(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """
    Sign data using RSA private key with SHA-256 and PKCS#1 v1.5 padding.
    
    Args:
        data: Data to sign
        private_key: RSA private key for signing
        
    Returns:
        Digital signature bytes
        
    Raises:
        ValueError: If signing fails
    """
    try:
        signature = private_key.sign(
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return signature
    except Exception as e:
        raise ValueError(f"Failed to sign data: {str(e)}")


def verify_signature(data: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    """
    Verify RSA signature using public key with SHA-256 and PKCS#1 v1.5 padding.
    
    Args:
        data: Original data that was signed
        signature: Digital signature to verify
        public_key: RSA public key for verification
        
    Returns:
        True if signature is valid, False otherwise
    """
    try:
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        # Any exception during verification means invalid signature
        return False


def load_private_key_from_pem(pem_data: str, password: bytes = None) -> rsa.RSAPrivateKey:
    """
    Load RSA private key from PEM format.
    
    Args:
        pem_data: PEM-encoded private key string
        password: Optional password for encrypted keys
        
    Returns:
        RSA private key object
        
    Raises:
        ValueError: If key loading fails
    """
    try:
        private_key = serialization.load_pem_private_key(
            pem_data.encode('utf-8'),
            password=password,
            backend=default_backend()
        )
        
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Key is not an RSA private key")
            
        return private_key
    except Exception as e:
        raise ValueError(f"Failed to load private key: {str(e)}")


def load_public_key_from_pem(pem_data: str) -> rsa.RSAPublicKey:
    """
    Load RSA public key from PEM format.
    
    Args:
        pem_data: PEM-encoded public key string
        
    Returns:
        RSA public key object
        
    Raises:
        ValueError: If key loading fails
    """
    try:
        public_key = serialization.load_pem_public_key(
            pem_data.encode('utf-8'),
            backend=default_backend()
        )
        
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("Key is not an RSA public key")
            
        return public_key
    except Exception as e:
        raise ValueError(f"Failed to load public key: {str(e)}")


def compute_sha256_hash(data: bytes) -> bytes:
    """
    Compute SHA-256 hash of data.
    
    Args:
        data: Input data to hash
        
    Returns:
        SHA-256 hash bytes
    """
    return hashlib.sha256(data).digest()


def generate_rsa_keypair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generate a new RSA keypair.
    
    Args:
        key_size: RSA key size in bits (default 2048)
        
    Returns:
        Tuple of (private_key, public_key)
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    
    return private_key, public_key