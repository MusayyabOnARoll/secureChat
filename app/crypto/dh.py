"""
Diffie-Hellman key exchange module.
Implements classical DH key exchange with key derivation function.
"""

import hashlib
import secrets
from typing import Tuple


# Standard DH parameters (RFC 3526 - 2048-bit MODP Group)
DEFAULT_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
)

DEFAULT_G = 2


def generate_dh_keypair(p: int = DEFAULT_P, g: int = DEFAULT_G) -> Tuple[int, int]:
    """
    Generate a Diffie-Hellman keypair.
    
    Args:
        p: Prime modulus (default: RFC 3526 2048-bit prime)
        g: Generator (default: 2)
        
    Returns:
        Tuple of (private_key, public_key) where public_key = g^private_key mod p
    """
    # Generate random private key in range [2, p-2]
    private_key = secrets.randbelow(p - 3) + 2
    
    # Compute public key: g^private_key mod p
    public_key = pow(g, private_key, p)
    
    return private_key, public_key


def compute_shared_secret(private_key: int, peer_public: int, p: int = DEFAULT_P) -> int:
    """
    Compute the Diffie-Hellman shared secret.
    
    Args:
        private_key: Our private key
        peer_public: Peer's public key
        p: Prime modulus (default: RFC 3526 2048-bit prime)
        
    Returns:
        Shared secret Ks = peer_public^private_key mod p
    """
    return pow(peer_public, private_key, p)


def derive_aes_key(shared_secret: int) -> bytes:
    """
    Derive AES-128 key from DH shared secret.
    
    Uses the key derivation function: K = Trunc16(SHA256(big_endian(Ks)))
    
    Args:
        shared_secret: DH shared secret (integer)
        
    Returns:
        16-byte AES key
    """
    # Convert shared secret to big-endian bytes
    # Calculate the number of bytes needed to represent the integer
    byte_length = (shared_secret.bit_length() + 7) // 8
    if byte_length == 0:
        byte_length = 1  # Handle case where shared_secret is 0
    
    shared_secret_bytes = shared_secret.to_bytes(byte_length, byteorder='big')
    
    # Compute SHA-256 hash
    hash_digest = hashlib.sha256(shared_secret_bytes).digest()
    
    # Truncate to first 16 bytes for AES-128
    aes_key = hash_digest[:16]
    
    return aes_key


def validate_dh_public_key(public_key: int, p: int = DEFAULT_P) -> bool:
    """
    Validate a Diffie-Hellman public key.
    
    Args:
        public_key: Public key to validate
        p: Prime modulus
        
    Returns:
        True if public key is valid, False otherwise
    """
    # Public key must be in range [2, p-1]
    if public_key < 2 or public_key >= p:
        return False
    
    # Additional check: ensure public key is not 1 (which would be weak)
    if public_key == 1:
        return False
    
    return True


def get_default_parameters() -> Tuple[int, int]:
    """
    Get the default DH parameters.
    
    Returns:
        Tuple of (p, g) - the default prime and generator
    """
    return DEFAULT_P, DEFAULT_G


class DHKeyExchange:
    """
    Diffie-Hellman key exchange session manager.
    """
    
    def __init__(self, p: int = DEFAULT_P, g: int = DEFAULT_G):
        """
        Initialize DH key exchange with parameters.
        
        Args:
            p: Prime modulus
            g: Generator
        """
        self.p = p
        self.g = g
        self.private_key = None
        self.public_key = None
        self.shared_secret = None
        self.session_key = None
    
    def generate_keypair(self) -> int:
        """
        Generate our DH keypair.
        
        Returns:
            Our public key
        """
        self.private_key, self.public_key = generate_dh_keypair(self.p, self.g)
        return self.public_key
    
    def compute_session_key(self, peer_public_key: int) -> bytes:
        """
        Compute session key from peer's public key.
        
        Args:
            peer_public_key: Peer's DH public key
            
        Returns:
            Derived AES session key
            
        Raises:
            ValueError: If keypair not generated or peer key invalid
        """
        if self.private_key is None:
            raise ValueError("Must generate keypair first")
        
        if not validate_dh_public_key(peer_public_key, self.p):
            raise ValueError("Invalid peer public key")
        
        self.shared_secret = compute_shared_secret(self.private_key, peer_public_key, self.p)
        self.session_key = derive_aes_key(self.shared_secret)
        
        return self.session_key