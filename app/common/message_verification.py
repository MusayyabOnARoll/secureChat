"""
Message verification and integrity checking module.

Implements comprehensive message verification including:
- Signature verification before decryption
- Sequence number validation for replay protection
- Timestamp validation
- Message integrity checking

Requirements: 4.4, 5.4
"""

import time
import logging
from typing import Tuple, Optional, Dict, Any
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.aes import decrypt
from app.crypto.sign import verify_signature
from app.common.protocol import ChatMessage, ErrorMessage
from app.common.utils import b64d, compute_message_hash
from app.common.session import SessionState
from app.common.sequence import SequenceManager


# Configure logging
logger = logging.getLogger(__name__)


class MessageVerifier:
    """
    Handles message verification and integrity checking.
    
    Implements requirements 4.4 and 5.4:
    - Signature verification before decryption
    - Sequence number and timestamp checking for replay protection
    - AES decryption and plaintext recovery
    """
    
    def __init__(self, sequence_manager: SequenceManager, timestamp_tolerance: int = 300):
        """
        Initialize message verifier.
        
        Args:
            sequence_manager: SequenceManager for replay protection
            timestamp_tolerance: Maximum allowed timestamp skew in seconds
        """
        self.sequence_manager = sequence_manager
        self.timestamp_tolerance = timestamp_tolerance
    
    def verify_message_complete(
        self,
        chat_message: ChatMessage,
        session: SessionState,
        peer_public_key: rsa.RSAPublicKey,
        session_id: str
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Complete message verification and decryption pipeline.
        
        Performs all verification steps in the correct order:
        1. Sequence number validation (replay protection)
        2. Timestamp validation (replay protection)
        3. Signature verification (integrity/authenticity)
        4. Message decryption (confidentiality)
        
        Args:
            chat_message: Received ChatMessage to verify
            session: Session state containing session key
            peer_public_key: Peer's RSA public key for signature verification
            session_id: Session identifier for sequence tracking
            
        Returns:
            Tuple of (success, plaintext_or_error, error_code)
            - If success=True: (True, plaintext_message, None)
            - If success=False: (False, error_message, error_code)
        """
        try:
            # Step 1: Validate sequence number for replay protection
            seq_valid, seq_error = self.sequence_manager.validate_recv_sequence(
                session_id, chat_message.seqno, chat_message.ts
            )
            
            if not seq_valid:
                logger.warning(f"Sequence validation failed: {seq_error}")
                return False, seq_error, "REPLAY"
            
            # Step 2: Additional timestamp validation
            if not self._validate_timestamp(chat_message.ts):
                error_msg = f"Timestamp {chat_message.ts} outside tolerance"
                logger.warning(f"Timestamp validation failed: {error_msg}")
                return False, error_msg, "REPLAY"
            
            # Step 3: Verify message signature before decryption
            sig_valid, sig_error = self._verify_message_signature(
                chat_message, peer_public_key
            )
            
            if not sig_valid:
                logger.warning(f"Signature verification failed: {sig_error}")
                return False, sig_error, "SIG_FAIL"
            
            # Step 4: Decrypt message content
            plaintext, decrypt_error = self._decrypt_message_content(
                chat_message, session
            )
            
            if plaintext is None:
                logger.error(f"Decryption failed: {decrypt_error}")
                return False, decrypt_error, "DECRYPT_FAIL"
            
            # Update session state on successful verification
            session.update_activity()
            session.message_count += 1
            
            logger.debug(f"Message {chat_message.seqno} verified and decrypted successfully")
            return True, plaintext, None
            
        except Exception as e:
            error_msg = f"Message verification error: {str(e)}"
            logger.error(error_msg)
            return False, error_msg, "DECRYPT_FAIL"
    
    def verify_signature_only(
        self,
        chat_message: ChatMessage,
        peer_public_key: rsa.RSAPublicKey
    ) -> Tuple[bool, str]:
        """
        Verify message signature without decryption.
        
        Useful for integrity checking without revealing message content.
        
        Args:
            chat_message: ChatMessage to verify
            peer_public_key: Peer's RSA public key
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        return self._verify_message_signature(chat_message, peer_public_key)
    
    def validate_replay_protection(
        self,
        chat_message: ChatMessage,
        session_id: str
    ) -> Tuple[bool, str]:
        """
        Validate message against replay attacks.
        
        Checks sequence number ordering and timestamp freshness.
        
        Args:
            chat_message: ChatMessage to validate
            session_id: Session identifier
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        # Validate sequence number and timestamp
        seq_valid, seq_error = self.sequence_manager.validate_recv_sequence(
            session_id, chat_message.seqno, chat_message.ts
        )
        
        if not seq_valid:
            return False, seq_error
        
        # Additional timestamp validation
        if not self._validate_timestamp(chat_message.ts):
            return False, f"Timestamp {chat_message.ts} outside acceptable range"
        
        return True, ""
    
    def check_message_integrity(
        self,
        chat_message: ChatMessage,
        peer_public_key: rsa.RSAPublicKey
    ) -> Dict[str, Any]:
        """
        Comprehensive message integrity check.
        
        Returns detailed information about message integrity status.
        
        Args:
            chat_message: ChatMessage to check
            peer_public_key: Peer's RSA public key
            
        Returns:
            Dictionary with integrity check results
        """
        result = {
            "valid": False,
            "signature_valid": False,
            "timestamp_valid": False,
            "format_valid": False,
            "errors": []
        }
        
        try:
            # Check message format
            if self._validate_message_format(chat_message):
                result["format_valid"] = True
            else:
                result["errors"].append("Invalid message format")
            
            # Check timestamp
            if self._validate_timestamp(chat_message.ts):
                result["timestamp_valid"] = True
            else:
                result["errors"].append("Invalid timestamp")
            
            # Check signature
            sig_valid, sig_error = self._verify_message_signature(
                chat_message, peer_public_key
            )
            
            if sig_valid:
                result["signature_valid"] = True
            else:
                result["errors"].append(f"Signature verification failed: {sig_error}")
            
            # Overall validity
            result["valid"] = (
                result["format_valid"] and 
                result["timestamp_valid"] and 
                result["signature_valid"]
            )
            
        except Exception as e:
            result["errors"].append(f"Integrity check error: {str(e)}")
        
        return result
    
    def _verify_message_signature(
        self,
        chat_message: ChatMessage,
        peer_public_key: rsa.RSAPublicKey
    ) -> Tuple[bool, str]:
        """
        Verify RSA signature of message.
        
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
            
            # Decode signature from base64
            signature_bytes = b64d(chat_message.sig)
            
            # Verify signature
            if verify_signature(message_hash, signature_bytes, peer_public_key):
                return True, ""
            else:
                return False, "RSA signature verification failed"
                
        except Exception as e:
            return False, f"Signature verification error: {str(e)}"
    
    def _decrypt_message_content(
        self,
        chat_message: ChatMessage,
        session: SessionState
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Decrypt message content using session key.
        
        Args:
            chat_message: ChatMessage to decrypt
            session: Session state containing session key
            
        Returns:
            Tuple of (plaintext_or_none, error_message_or_none)
        """
        try:
            if not session.session_key:
                return None, "Session key not available"
            
            # Decode ciphertext from base64
            ciphertext_bytes = b64d(chat_message.ct)
            
            # Decrypt with AES-128
            plaintext_bytes = decrypt(ciphertext_bytes, session.session_key)
            
            # Convert to string
            plaintext = plaintext_bytes.decode('utf-8')
            
            return plaintext, None
            
        except Exception as e:
            return None, f"Decryption failed: {str(e)}"
    
    def _validate_timestamp(self, timestamp: int) -> bool:
        """
        Validate timestamp is within acceptable range.
        
        Args:
            timestamp: Unix timestamp to validate
            
        Returns:
            True if timestamp is valid
        """
        current_time = int(time.time())
        time_diff = abs(current_time - timestamp)
        
        return time_diff <= self.timestamp_tolerance
    
    def _validate_message_format(self, chat_message: ChatMessage) -> bool:
        """
        Validate basic message format requirements.
        
        Args:
            chat_message: ChatMessage to validate
            
        Returns:
            True if format is valid
        """
        try:
            # Check required fields are present and valid
            if chat_message.seqno <= 0:
                return False
            
            if chat_message.ts <= 0:
                return False
            
            if not chat_message.ct or not chat_message.sig:
                return False
            
            # Validate base64 encoding
            b64d(chat_message.ct)
            b64d(chat_message.sig)
            
            return True
            
        except Exception:
            return False


class ReplayProtectionValidator:
    """
    Specialized validator for replay attack prevention.
    
    Implements strict sequence number and timestamp validation
    as required by requirements 5.1, 5.2, 5.3.
    """
    
    def __init__(self, sequence_manager: SequenceManager):
        """
        Initialize replay protection validator.
        
        Args:
            sequence_manager: SequenceManager for sequence tracking
        """
        self.sequence_manager = sequence_manager
    
    def validate_message_ordering(
        self,
        chat_message: ChatMessage,
        session_id: str
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Validate message ordering for replay protection.
        
        Args:
            chat_message: ChatMessage to validate
            session_id: Session identifier
            
        Returns:
            Tuple of (is_valid, error_message, error_code)
        """
        # Validate through sequence manager
        is_valid, error_msg = self.sequence_manager.validate_recv_sequence(
            session_id, chat_message.seqno, chat_message.ts
        )
        
        if not is_valid:
            return False, error_msg, "REPLAY"
        
        return True, "", None
    
    def check_sequence_gap(
        self,
        current_seq: int,
        expected_seq: int,
        max_gap: int = 100
    ) -> Tuple[bool, str]:
        """
        Check for suspicious sequence number gaps.
        
        Args:
            current_seq: Current sequence number
            expected_seq: Expected sequence number
            max_gap: Maximum allowed gap
            
        Returns:
            Tuple of (is_acceptable, warning_message)
        """
        gap = current_seq - expected_seq
        
        if gap > max_gap:
            return False, f"Large sequence gap detected: {gap} (max: {max_gap})"
        
        if gap < 0:
            return False, f"Sequence number went backwards: {current_seq} < {expected_seq}"
        
        return True, ""


def create_error_response(error_code: str, message: str) -> ErrorMessage:
    """
    Create standardized error response message.
    
    Args:
        error_code: Error code (BAD_CERT, SIG_FAIL, REPLAY, etc.)
        message: Human-readable error message
        
    Returns:
        ErrorMessage object
    """
    return ErrorMessage(
        type="error",
        code=error_code,
        message=message
    )


def log_verification_failure(
    chat_message: ChatMessage,
    error_code: str,
    error_message: str,
    session_id: Optional[str] = None
):
    """
    Log message verification failure for security monitoring.
    
    Args:
        chat_message: Failed ChatMessage
        error_code: Error code
        error_message: Error description
        session_id: Optional session identifier
    """
    log_data = {
        "event": "message_verification_failed",
        "error_code": error_code,
        "error_message": error_message,
        "seqno": chat_message.seqno,
        "timestamp": chat_message.ts,
        "session_id": session_id
    }
    
    logger.warning(f"Message verification failed: {log_data}")


def validate_message_chain(
    messages: list[ChatMessage],
    peer_public_key: rsa.RSAPublicKey
) -> Tuple[bool, list[str]]:
    """
    Validate a chain of messages for integrity and ordering.
    
    Args:
        messages: List of ChatMessages in order
        peer_public_key: Peer's RSA public key
        
    Returns:
        Tuple of (all_valid, list_of_errors)
    """
    errors = []
    verifier = MessageVerifier(SequenceManager())
    
    last_seqno = 0
    last_timestamp = 0
    
    for i, msg in enumerate(messages):
        # Check sequence ordering
        if msg.seqno <= last_seqno:
            errors.append(f"Message {i}: Invalid sequence {msg.seqno} <= {last_seqno}")
        
        # Check timestamp ordering
        if msg.ts < last_timestamp:
            errors.append(f"Message {i}: Timestamp went backwards {msg.ts} < {last_timestamp}")
        
        # Verify signature
        sig_valid, sig_error = verifier.verify_signature_only(msg, peer_public_key)
        if not sig_valid:
            errors.append(f"Message {i}: {sig_error}")
        
        last_seqno = msg.seqno
        last_timestamp = msg.ts
    
    return len(errors) == 0, errors