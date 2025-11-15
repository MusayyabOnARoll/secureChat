"""Pydantic models for SecureChat protocol messages."""

from pydantic import BaseModel, Field, field_validator
from typing import Literal, Optional
import base64
import re


class HelloMessage(BaseModel):
    """Client/Server hello message with certificate exchange."""
    type: Literal["hello"]
    cert: str = Field(..., description="X.509 certificate in PEM format")
    nonce: str = Field(..., description="Base64-encoded random nonce")
    
    @field_validator('cert')
    @classmethod
    def validate_cert_format(cls, v):
        """Validate PEM certificate format."""
        # Strip whitespace for validation but preserve original format
        v_stripped = v.strip()
        if not v_stripped.startswith('-----BEGIN CERTIFICATE-----'):
            raise ValueError('Certificate must be in PEM format')
        if not v_stripped.endswith('-----END CERTIFICATE-----'):
            raise ValueError('Certificate must be in PEM format')
        return v
    
    @field_validator('nonce')
    @classmethod
    def validate_nonce_base64(cls, v):
        """Validate nonce is valid base64."""
        try:
            base64.b64decode(v)
        except Exception:
            raise ValueError('Nonce must be valid base64')
        return v


class ServerHelloMessage(BaseModel):
    """Server hello response message."""
    type: Literal["server_hello"]
    cert: str = Field(..., description="Server X.509 certificate in PEM format")
    nonce: str = Field(..., description="Base64-encoded random nonce")
    
    @field_validator('cert')
    @classmethod
    def validate_cert_format(cls, v):
        """Validate PEM certificate format."""
        # Strip whitespace for validation but preserve original format
        v_stripped = v.strip()
        if not v_stripped.startswith('-----BEGIN CERTIFICATE-----'):
            raise ValueError('Certificate must be in PEM format')
        if not v_stripped.endswith('-----END CERTIFICATE-----'):
            raise ValueError('Certificate must be in PEM format')
        return v
    
    @field_validator('nonce')
    @classmethod
    def validate_nonce_base64(cls, v):
        """Validate nonce is valid base64."""
        try:
            base64.b64decode(v)
        except Exception:
            raise ValueError('Nonce must be valid base64')
        return v


class RegisterMessage(BaseModel):
    """User registration message (encrypted in Control Plane)."""
    type: Literal["register"]
    email: str = Field(..., description="User email address")
    username: str = Field(..., description="Unique username")
    password: str = Field(..., description="User password")
    
    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        """Basic email validation."""
        if '@' not in v or '.' not in v:
            raise ValueError('Invalid email format')
        return v
    
    @field_validator('username')
    @classmethod
    def validate_username(cls, v):
        """Username validation."""
        if len(v) < 3 or len(v) > 50:
            raise ValueError('Username must be 3-50 characters')
        if not re.match(r'^[a-zA-Z0-9_]+$', v):
            raise ValueError('Username can only contain letters, numbers, and underscores')
        return v
    
    @field_validator('password')
    @classmethod
    def validate_password(cls, v):
        """Password validation."""
        if len(v) < 6:
            raise ValueError('Password must be at least 6 characters')
        return v


class LoginMessage(BaseModel):
    """User login message (encrypted in Control Plane)."""
    type: Literal["login"]
    email: str = Field(..., description="User email address")
    password: str = Field(..., description="User password")
    
    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        """Basic email validation."""
        if '@' not in v or '.' not in v:
            raise ValueError('Invalid email format')
        return v


class DHClientMessage(BaseModel):
    """Diffie-Hellman client message with public parameters."""
    type: Literal["dh_client"]
    g: int = Field(..., description="DH generator", gt=1)
    p: int = Field(..., description="DH prime modulus", gt=1)
    A: int = Field(..., description="Client public key g^a mod p", gt=0)
    
    @field_validator('p')
    @classmethod
    def validate_prime(cls, v):
        """Basic validation that p is a reasonable size."""
        if v.bit_length() < 512:
            raise ValueError('Prime p must be at least 512 bits')
        return v
    
    @field_validator('A')
    @classmethod
    def validate_public_key(cls, v, info):
        """Validate A is within valid range."""
        # In Pydantic v2, we need to access the data differently
        if hasattr(info, 'data') and 'p' in info.data and v >= info.data['p']:
            raise ValueError('Public key A must be less than p')
        return v


class DHServerMessage(BaseModel):
    """Diffie-Hellman server response message."""
    type: Literal["dh_server"]
    B: int = Field(..., description="Server public key g^b mod p", gt=0)


class ChatMessage(BaseModel):
    """Encrypted chat message with signature."""
    type: Literal["msg"]
    seqno: int = Field(..., description="Sequence number", ge=1)
    ts: int = Field(..., description="Unix timestamp", gt=0)
    ct: str = Field(..., description="Base64-encoded AES ciphertext")
    sig: str = Field(..., description="Base64-encoded RSA signature")
    
    @field_validator('ct')
    @classmethod
    def validate_ciphertext_base64(cls, v):
        """Validate ciphertext is valid base64."""
        try:
            base64.b64decode(v)
        except Exception:
            raise ValueError('Ciphertext must be valid base64')
        return v
    
    @field_validator('sig')
    @classmethod
    def validate_signature_base64(cls, v):
        """Validate signature is valid base64."""
        try:
            base64.b64decode(v)
        except Exception:
            raise ValueError('Signature must be valid base64')
        return v


class SessionReceipt(BaseModel):
    """Non-repudiation session receipt."""
    type: Literal["receipt"]
    peer: str = Field(..., description="Peer certificate fingerprint")
    first_seq: int = Field(..., description="First sequence number in session", ge=1)
    last_seq: int = Field(..., description="Last sequence number in session", ge=1)
    transcript_sha256: str = Field(..., description="SHA-256 hash of transcript")
    sig: str = Field(..., description="Base64-encoded RSA signature over transcript hash")
    
    @field_validator('last_seq')
    @classmethod
    def validate_sequence_order(cls, v, info):
        """Validate last_seq >= first_seq."""
        # In Pydantic v2, we need to access the data differently
        if hasattr(info, 'data') and 'first_seq' in info.data and v < info.data['first_seq']:
            raise ValueError('last_seq must be >= first_seq')
        return v
    
    @field_validator('transcript_sha256')
    @classmethod
    def validate_sha256_format(cls, v):
        """Validate SHA-256 hash format."""
        if not re.match(r'^[a-fA-F0-9]{64}$', v):
            raise ValueError('transcript_sha256 must be 64-character hex string')
        return v
    
    @field_validator('sig')
    @classmethod
    def validate_signature_base64(cls, v):
        """Validate signature is valid base64."""
        try:
            base64.b64decode(v)
        except Exception:
            raise ValueError('Signature must be valid base64')
        return v


class ErrorMessage(BaseModel):
    """Error response message."""
    type: Literal["error"]
    code: str = Field(..., description="Error code")
    message: str = Field(..., description="Human-readable error message")
    
    @field_validator('code')
    @classmethod
    def validate_error_code(cls, v):
        """Validate error code format."""
        valid_codes = ['BAD_CERT', 'CERT_MISMATCH', 'CERT_EXPIRED', 'SIG_FAIL', 
                      'REPLAY', 'DECRYPT_FAIL', 'AUTH_FAIL']
        if v not in valid_codes:
            raise ValueError(f'Invalid error code. Must be one of: {valid_codes}')
        return v
