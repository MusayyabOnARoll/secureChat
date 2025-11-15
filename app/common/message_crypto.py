"""
Message encryption and decryption pipeline for SecureChat system.

Implements the complete message processing pipeline including:
- Message encryption with AES-128
- Message signing with RSA
- Message verification and decryption
- Replay protection through sequence numbers

Requirements: 4.1, 4.2, 4.3, 4.4, 5.4
"""

import time
import hashlib
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.aes import encrypt, decrypt
from app.crypto.sign import sign_data, verify_signature
from app.common.protocol import ChatMessage
from app.common.utils import b64e, b64d, compute_message_hash
from app.common.session import SessionState
from app.common.sequence import SequenceManager


class MessageEncryptionPipeline:
    """
    Handles message encryption and signing pipeline.
    
    Implements requirements 4.1, 4.2, 4.3:
    - AES-128 encryption of plaintext messages
    - SHA-256 hash computation over seqno || timestamp || ciphertext
    - RSA signature generation over message hash
    """
    
    def __init__(self, sequence_manager: SequenceManager):
        """
        Initialize message encryption pipeline.
        
        Args:
            sequence_manager: SequenceManager for sequence number handling
        """
        self.sequence_manager = sequence_manager
    
    def encrypt_message(
        self,
        plaintext: str,
        session: SessionState,
        private_key: rsa.RSAPrivateKey
    ) -> ChatMessage:
        """
        Encrypt and sign a plaintext message.
        
        Args:
            plaintext: Message content to encrypt
            session: Session state containing session key and sequence info
            private_key: RSA private key for signing
            
        Returns:
            ChatMessage with encrypted content and signature
            
        Raises:
            ValueError: If session key not established or encryption fails
        """
        if not session.session_key:
            raise ValueError("Session key not established")
        
        if not session.is_key_established:
            raise ValueError("Key agreement not completed")
        
        # Get next sequence number and current timestamp
        seqno = session.increment_send_sequence()
        timestamp = int(time.time())
        
        # Encrypt plaintext with AES-128
        plaintext_bytes = plaintext.encode('utf-8')
        ciphertext_bytes = encrypt(plaintext_bytes, session.session_key)
        ciphertext_b64 = b64e(ciphertext_bytes)
        
        # Compute message hash: SHA256(seqno || timestamp || ciphertext)
        message_hash = compute_message_hash(seqno, timestamp, ciphertext_b64)
        
        # Sign the message hash with RSA private key
        signature_bytes = sign_data(message_hash, private_key)
        signature_b64 = b64e(signature_bytes)
        
        # Create ChatMessage
        chat_message = ChatMessage(
            type="msg",
            seqno=seqno,
            ts=timestamp,
            ct=ciphertext_b64,
            sig=signature_b64
        )
        
        # Update session metadata
        session.message_count += 1
        session.update_activity()
        
        return chat_message
    
    def prepare_message_for_signing(
        self,
        plaintext: str,
        seqno: int,
        timestamp: int,
        session_key: bytes
    ) -> Tuple[str, bytes]:
        """
        Prepare message for signing by encrypting and computing hash.
        
        Args:
            plaintext: Message content
            seqno: Sequence number
            timestamp: Unix timestamp
            session_key: AES session key
            
        Returns:
            Tuple of (base64_ciphertext, message_hash)
        """
        # Encrypt plaintext
        plaintext_bytes = plaintext.encode('utf-8')
        ciphertext_bytes = encrypt(plaintext_bytes, session_key)
        ciphertext_b64 = b64e(ciphertext_bytes)
        
        # Compute message hash
        message_hash = compute_message_hash(seqno, timestamp, ciphertext_b64)
        
        return ciphertext_b64, message_hash


class MessageVerificationPipeline:
    """
    Handles message verification and decryption pipeline.
    
    Implements requirements 4.4, 5.4:
    - Signature verification before decryption
    - Sequence number and timestamp validation
    - AES decryption and plaintext recovery
    """
    
    def __init__(self, sequence_manager: SequenceManager):
        """
        Initialize message verification pipeline.
        
        Args:
            sequence_manager: SequenceManager for replay protection
        """
        self.sequence_manager = sequence_manager
    
    def verify_and_decrypt_message(
        self,
        chat_message: ChatMessage,
        session: SessionState,
        peer_public_key: rsa.RSAPublicKey
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Verify signature and decrypt a received message.
        
        Args:
            chat_message: Received ChatMessage
            session: Session state containing session key
            peer_public_key: Peer's RSA public key for signature verification
            
        Returns:
            Tuple of (success, error_or_plaintext, error_code)
            - If success=True: (True, plaintext_message, None)
            - If success=False: (False, error_message, error_code)
        """
        try:
            # Validate sequence number for replay protection
            if not session.validate_recv_sequence(chat_message.seqno):
                return False, f"REPLAY: Invalid sequence number {chat_message.seqno}", "REPLAY"
            
            # Validate timestamp
            if not self._validate_timestamp(chat_message.ts):
                return False, f"REPLAY: Invalid timestamp {chat_message.ts}", "REPLAY"
            
            # Verify message signature before decryption
            message_hash = compute_message_hash(
                chat_message.seqno,
                chat_message.ts,
                chat_message.ct
            )
            
            signature_bytes = b64d(chat_message.sig)
            
            if not verify_signature(message_hash, signature_bytes, peer_public_key):
                return False, "SIG_FAIL: Message signature verification failed", "SIG_FAIL"
            
            # Decrypt message content
            if not session.session_key:
                return False, "DECRYPT_FAIL: Session key not available", "DECRYPT_FAIL"
            
            ciphertext_bytes = b64d(chat_message.ct)
            plaintext_bytes = decrypt(ciphertext_bytes, session.session_key)
            plaintext = plaintext_bytes.decode('utf-8')
            
            # Update session metadata
            session.message_count += 1
            session.update_activity()
            
            return True, plaintext, None
            
        except Exception as e:
            return False, f"DECRYPT_FAIL: {str(e)}", "DECRYPT_FAIL"
    
    def verify_signature_only(
        self,
        chat_message: ChatMessage,
        peer_public_key: rsa.RSAPublicKey
    ) -> Tuple[bool, str]:
        """
        Verify message signature without decryption.
        
        Args:
            chat_message: ChatMessage to verify
            peer_public_key: Peer's RSA public key
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            # Compute expected message hash
            message_hash = compute_message_hash(
                chat_message.seqno,
                chat_message.ts,
                chat_message.ct
            )
            
            # Verify signature
            signature_bytes = b64d(chat_message.sig)
            
            if verify_signature(message_hash, signature_bytes, peer_public_key):
                return True, ""
            else:
                return False, "Signature verification failed"
                
        except Exception as e:
            return False, f"Signature verification error: {str(e)}"
    
    def validate_message_metadata(
        self,
        seqno: int,
        timestamp: int,
        session_id: str
    ) -> Tuple[bool, str]:
        """
        Validate message sequence number and timestamp.
        
        Args:
            seqno: Message sequence number
            timestamp: Message timestamp
            session_id: Session identifier
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        # Validate sequence number through sequence manager
        is_valid, error_msg = self.sequence_manager.validate_recv_sequence(
            session_id, seqno, timestamp
        )
        
        if not is_valid:
            return False, error_msg
        
        # Additional timestamp validation
        if not self._validate_timestamp(timestamp):
            return False, f"Timestamp {timestamp} outside acceptable range"
        
        return True, ""
    
    def _validate_timestamp(self, timestamp: int, tolerance_seconds: int = 300) -> bool:
        """
        Validate timestamp is within acceptable range.
        
        Args:
            timestamp: Unix timestamp to validate
            tolerance_seconds: Maximum allowed time skew (default: 5 minutes)
            
        Returns:
            True if timestamp is valid
        """
        current_time = int(time.time())
        time_diff = abs(current_time - timestamp)
        
        return time_diff <= tolerance_seconds


class SecureMessageHandler:
    """
    High-level interface for secure message processing.
    
    Combines encryption and verification pipelines for complete
    message handling functionality.
    """
    
    def __init__(self, sequence_manager: SequenceManager):
        """
        Initialize secure message handler.
        
        Args:
            sequence_manager: SequenceManager for sequence tracking
        """
        self.encryption_pipeline = MessageEncryptionPipeline(sequence_manager)
        self.verification_pipeline = MessageVerificationPipeline(sequence_manager)
    
    def send_message(
        self,
        plaintext: str,
        session: SessionState,
        private_key: rsa.RSAPrivateKey
    ) -> ChatMessage:
        """
        Encrypt and sign message for sending.
        
        Args:
            plaintext: Message content
            session: Session state
            private_key: RSA private key for signing
            
        Returns:
            Encrypted and signed ChatMessage
        """
        return self.encryption_pipeline.encrypt_message(plaintext, session, private_key)
    
    def receive_message(
        self,
        chat_message: ChatMessage,
        session: SessionState,
        peer_public_key: rsa.RSAPublicKey
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Verify and decrypt received message.
        
        Args:
            chat_message: Received ChatMessage
            session: Session state
            peer_public_key: Peer's RSA public key
            
        Returns:
            Tuple of (success, message_or_error, error_code)
        """
        return self.verification_pipeline.verify_and_decrypt_message(
            chat_message, session, peer_public_key
        )
    
    def validate_message_integrity(
        self,
        chat_message: ChatMessage,
        peer_public_key: rsa.RSAPublicKey
    ) -> bool:
        """
        Validate message integrity without decryption.
        
        Args:
            chat_message: ChatMessage to validate
            peer_public_key: Peer's RSA public key
            
        Returns:
            True if message integrity is valid
        """
        is_valid, _ = self.verification_pipeline.verify_signature_only(
            chat_message, peer_public_key
        )
        return is_valid


def create_test_message(
    plaintext: str,
    session_key: bytes,
    private_key: rsa.RSAPrivateKey,
    seqno: int = 1,
    timestamp: Optional[int] = None
) -> ChatMessage:
    """
    Create a test message for testing purposes.
    
    Args:
        plaintext: Message content
        session_key: AES session key
        private_key: RSA private key for signing
        seqno: Sequence number (default: 1)
        timestamp: Unix timestamp (default: current time)
        
    Returns:
        ChatMessage with encrypted content and signature
    """
    if timestamp is None:
        timestamp = int(time.time())
    
    # Encrypt plaintext
    plaintext_bytes = plaintext.encode('utf-8')
    ciphertext_bytes = encrypt(plaintext_bytes, session_key)
    ciphertext_b64 = b64e(ciphertext_bytes)
    
    # Compute message hash and sign
    message_hash = compute_message_hash(seqno, timestamp, ciphertext_b64)
    signature_bytes = sign_data(message_hash, private_key)
    signature_b64 = b64e(signature_bytes)
    
    return ChatMessage(
        type="msg",
        seqno=seqno,
        ts=timestamp,
        ct=ciphertext_b64,
        sig=signature_b64
    )


def verify_test_message(
    chat_message: ChatMessage,
    session_key: bytes,
    public_key: rsa.RSAPublicKey
) -> Tuple[bool, Optional[str]]:
    """
    Verify and decrypt a test message.
    
    Args:
        chat_message: ChatMessage to verify
        session_key: AES session key
        public_key: RSA public key for verification
        
    Returns:
        Tuple of (success, plaintext_or_none)
    """
    try:
        # Verify signature
        message_hash = compute_message_hash(
            chat_message.seqno,
            chat_message.ts,
            chat_message.ct
        )
        
        signature_bytes = b64d(chat_message.sig)
        
        if not verify_signature(message_hash, signature_bytes, public_key):
            return False, None
        
        # Decrypt message
        ciphertext_bytes = b64d(chat_message.ct)
        plaintext_bytes = decrypt(ciphertext_bytes, session_key)
        plaintext = plaintext_bytes.decode('utf-8')
        
        return True, plaintext
        
    except Exception:
        return False, None