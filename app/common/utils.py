"""Helper utilities for SecureChat protocol."""

import base64
import hashlib
import time
import json
from typing import Union, Dict, Any
from pydantic import BaseModel


def now_ms() -> int:
    """Get current Unix timestamp in milliseconds.
    
    Returns:
        int: Current timestamp in milliseconds since epoch
    """
    return int(time.time() * 1000)


def b64e(b: bytes) -> str:
    """Base64 encode bytes to string.
    
    Args:
        b: Bytes to encode
        
    Returns:
        str: Base64-encoded string
    """
    return base64.b64encode(b).decode('ascii')


def b64d(s: str) -> bytes:
    """Base64 decode string to bytes.
    
    Args:
        s: Base64-encoded string
        
    Returns:
        bytes: Decoded bytes
        
    Raises:
        ValueError: If string is not valid base64
    """
    try:
        return base64.b64decode(s)
    except Exception as e:
        raise ValueError(f"Invalid base64 string: {e}")


def sha256_hex(data: bytes) -> str:
    """Compute SHA-256 hash and return as hex string.
    
    Args:
        data: Bytes to hash
        
    Returns:
        str: SHA-256 hash as lowercase hex string
    """
    return hashlib.sha256(data).hexdigest()


def serialize_message(message: BaseModel) -> str:
    """Serialize a Pydantic message model to JSON string.
    
    Args:
        message: Pydantic message model instance
        
    Returns:
        str: JSON-serialized message
    """
    if hasattr(message, 'model_dump_json'):
        # Pydantic v2
        return message.model_dump_json()
    else:
        # Pydantic v1 fallback
        return message.json()


def serialize_message_bytes(message: BaseModel) -> bytes:
    """Serialize a Pydantic message model to JSON bytes.
    
    Args:
        message: Pydantic message model instance
        
    Returns:
        bytes: JSON-serialized message as bytes
    """
    if hasattr(message, 'model_dump_json'):
        # Pydantic v2
        return message.model_dump_json().encode('utf-8')
    else:
        # Pydantic v1 fallback
        return message.json().encode('utf-8')


def deserialize_message(json_str: str, message_class: type) -> BaseModel:
    """Deserialize JSON string to Pydantic message model.
    
    Args:
        json_str: JSON string to deserialize
        message_class: Pydantic model class to deserialize to
        
    Returns:
        BaseModel: Deserialized message instance
        
    Raises:
        ValueError: If JSON is invalid or doesn't match model
    """
    try:
        if hasattr(message_class, 'model_validate_json'):
            # Pydantic v2
            return message_class.model_validate_json(json_str)
        else:
            # Pydantic v1 fallback
            return message_class.parse_raw(json_str)
    except Exception as e:
        raise ValueError(f"Failed to deserialize message: {e}")


def deserialize_message_bytes(json_bytes: bytes, message_class: type) -> BaseModel:
    """Deserialize JSON bytes to Pydantic message model.
    
    Args:
        json_bytes: JSON bytes to deserialize
        message_class: Pydantic model class to deserialize to
        
    Returns:
        BaseModel: Deserialized message instance
        
    Raises:
        ValueError: If JSON is invalid or doesn't match model
    """
    try:
        if hasattr(message_class, 'model_validate_json'):
            # Pydantic v2
            return message_class.model_validate_json(json_bytes)
        else:
            # Pydantic v1 fallback
            return message_class.parse_raw(json_bytes)
    except Exception as e:
        raise ValueError(f"Failed to deserialize message: {e}")


def compute_message_hash(seqno: int, timestamp: int, ciphertext: str) -> bytes:
    """Compute message hash for signature: SHA256(seqno || timestamp || ciphertext).
    
    Args:
        seqno: Sequence number
        timestamp: Unix timestamp
        ciphertext: Base64-encoded ciphertext
        
    Returns:
        bytes: SHA-256 hash of concatenated fields
    """
    # Convert to bytes and concatenate
    seqno_bytes = seqno.to_bytes(4, byteorder='big')
    timestamp_bytes = timestamp.to_bytes(8, byteorder='big')
    ciphertext_bytes = ciphertext.encode('utf-8')
    
    combined = seqno_bytes + timestamp_bytes + ciphertext_bytes
    return hashlib.sha256(combined).digest()


def generate_nonce(length: int = 16) -> str:
    """Generate a random nonce as base64 string.
    
    Args:
        length: Length of random bytes to generate
        
    Returns:
        str: Base64-encoded random nonce
    """
    import os
    random_bytes = os.urandom(length)
    return b64e(random_bytes)


def validate_timestamp(timestamp: int, tolerance_ms: int = 300000) -> bool:
    """Validate timestamp is within acceptable range of current time.
    
    Args:
        timestamp: Timestamp to validate (in milliseconds)
        tolerance_ms: Maximum allowed difference from current time (default 5 minutes)
        
    Returns:
        bool: True if timestamp is valid
    """
    current_time = now_ms()
    time_diff = abs(current_time - timestamp)
    return time_diff <= tolerance_ms
