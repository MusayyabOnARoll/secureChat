"""
AES-128 encryption/decryption module with PKCS#7 padding.
Implements ECB mode encryption as specified in the requirements.
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Apply PKCS#7 padding to data.
    
    Args:
        data: Input data to pad
        block_size: Block size in bytes (16 for AES)
        
    Returns:
        Padded data
    """
    padding_length = block_size - (len(data) % block_size)
    padding = bytes([padding_length] * padding_length)
    return data + padding


def pkcs7_unpad(padded_data: bytes) -> bytes:
    """
    Remove PKCS#7 padding from data.
    
    Args:
        padded_data: Padded data to unpad
        
    Returns:
        Unpadded data
        
    Raises:
        ValueError: If padding is invalid
    """
    if not padded_data:
        raise ValueError("Cannot unpad empty data")
    
    padding_length = padded_data[-1]
    
    if padding_length == 0 or padding_length > 16:
        raise ValueError("Invalid padding length")
    
    if len(padded_data) < padding_length:
        raise ValueError("Padding length exceeds data length")
    
    # Verify all padding bytes are correct
    for i in range(padding_length):
        if padded_data[-(i + 1)] != padding_length:
            raise ValueError("Invalid padding bytes")
    
    return padded_data[:-padding_length]


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt plaintext using AES-128 in ECB mode with PKCS#7 padding.
    
    Args:
        plaintext: Data to encrypt
        key: 16-byte AES key
        
    Returns:
        Encrypted ciphertext
        
    Raises:
        ValueError: If key length is not 16 bytes
    """
    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    
    # Apply PKCS#7 padding
    padded_plaintext = pkcs7_pad(plaintext)
    
    # Create AES cipher in ECB mode
    cipher = Cipher(
        algorithms.AES(key),
        modes.ECB(),
        backend=default_backend()
    )
    
    # Encrypt the padded plaintext
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    
    return ciphertext


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt ciphertext using AES-128 in ECB mode and remove PKCS#7 padding.
    
    Args:
        ciphertext: Data to decrypt
        key: 16-byte AES key
        
    Returns:
        Decrypted plaintext
        
    Raises:
        ValueError: If key length is not 16 bytes or decryption fails
    """
    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length must be multiple of 16 bytes")
    
    # Create AES cipher in ECB mode
    cipher = Cipher(
        algorithms.AES(key),
        modes.ECB(),
        backend=default_backend()
    )
    
    # Decrypt the ciphertext
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove PKCS#7 padding
    plaintext = pkcs7_unpad(padded_plaintext)
    
    return plaintext