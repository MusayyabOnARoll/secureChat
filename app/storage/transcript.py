"""
Append-only transcript logging and hash computation for non-repudiation.

This module implements the transcript management system that provides:
- Append-only message logging with all required fields
- Transcript hash computation for integrity verification
- Session receipt generation and verification
- Offline verification capabilities
"""

import os
import hashlib
import threading
from typing import Optional, List, Tuple
from datetime import datetime
from pathlib import Path

from app.crypto.pki import get_certificate_fingerprint
from app.crypto.sign import sign_data, verify_signature, compute_sha256_hash
from app.common.protocol import SessionReceipt, ChatMessage
from app.common.utils import b64e, b64d, sha256_hex
from cryptography.hazmat.primitives.asymmetric import rsa


class TranscriptManager:
    """
    Manages append-only transcript logging for secure chat sessions.
    
    Transcript format: seqno|timestamp|ciphertext|signature|peer_cert_fingerprint
    Each line represents one message in the session.
    """
    
    def __init__(self, transcript_file: str, peer_cert_pem: str):
        """
        Initialize transcript manager.
        
        Args:
            transcript_file: Path to transcript file
            peer_cert_pem: Peer certificate in PEM format for fingerprint tracking
        """
        self.transcript_file = transcript_file
        self.peer_fingerprint = get_certificate_fingerprint(peer_cert_pem)
        self._lock = threading.Lock()
        
        # Ensure transcript directory exists
        transcript_dir = os.path.dirname(transcript_file)
        if transcript_dir:  # Only create directory if there's actually a directory path
            os.makedirs(transcript_dir, exist_ok=True)
        
        # Initialize transcript file if it doesn't exist
        if not os.path.exists(transcript_file):
            with open(transcript_file, 'w', encoding='utf-8') as f:
                f.write(f"# SecureChat Transcript - Peer: {self.peer_fingerprint}\n")
                f.write(f"# Started: {datetime.utcnow().isoformat()}Z\n")
                f.write("# Format: seqno|timestamp|ciphertext|signature|peer_cert_fingerprint\n")
    
    def append_message(self, message: ChatMessage) -> None:
        """
        Append a chat message to the transcript.
        
        Args:
            message: ChatMessage to log
        """
        with self._lock:
            transcript_line = f"{message.seqno}|{message.ts}|{message.ct}|{message.sig}|{self.peer_fingerprint}\n"
            
            with open(self.transcript_file, 'a', encoding='utf-8') as f:
                f.write(transcript_line)
    
    def append_message_fields(self, seqno: int, timestamp: int, ciphertext: str, 
                            signature: str) -> None:
        """
        Append message fields directly to transcript.
        
        Args:
            seqno: Sequence number
            timestamp: Unix timestamp
            ciphertext: Base64-encoded ciphertext
            signature: Base64-encoded signature
        """
        with self._lock:
            transcript_line = f"{seqno}|{timestamp}|{ciphertext}|{signature}|{self.peer_fingerprint}\n"
            
            with open(self.transcript_file, 'a', encoding='utf-8') as f:
                f.write(transcript_line)
    
    def get_transcript_lines(self) -> List[str]:
        """
        Get all transcript lines (excluding comments).
        
        Returns:
            List of transcript lines
        """
        if not os.path.exists(self.transcript_file):
            return []
        
        with open(self.transcript_file, 'r', encoding='utf-8') as f:
            lines = []
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    lines.append(line)
            return lines
    
    def compute_transcript_hash(self) -> str:
        """
        Compute SHA-256 hash of the transcript content.
        
        Returns:
            Hex-encoded SHA-256 hash of transcript
        """
        transcript_lines = self.get_transcript_lines()
        
        # Concatenate all transcript lines
        transcript_content = '\n'.join(transcript_lines)
        if transcript_content:
            transcript_content += '\n'  # Add final newline
        
        # Compute SHA-256 hash
        transcript_bytes = transcript_content.encode('utf-8')
        return sha256_hex(transcript_bytes)
    
    def get_sequence_range(self) -> Tuple[Optional[int], Optional[int]]:
        """
        Get the first and last sequence numbers in the transcript.
        
        Returns:
            Tuple of (first_seq, last_seq) or (None, None) if empty
        """
        transcript_lines = self.get_transcript_lines()
        
        if not transcript_lines:
            return None, None
        
        # Parse sequence numbers from transcript lines
        sequence_numbers = []
        for line in transcript_lines:
            parts = line.split('|')
            if len(parts) >= 1:
                try:
                    seqno = int(parts[0])
                    sequence_numbers.append(seqno)
                except ValueError:
                    continue
        
        if not sequence_numbers:
            return None, None
        
        return min(sequence_numbers), max(sequence_numbers)
    
    def generate_session_receipt(self, private_key: rsa.RSAPrivateKey) -> SessionReceipt:
        """
        Generate a session receipt with RSA signature over transcript hash.
        
        Args:
            private_key: RSA private key for signing
            
        Returns:
            SessionReceipt with signature
            
        Raises:
            ValueError: If transcript is empty or signing fails
        """
        # Get sequence range
        first_seq, last_seq = self.get_sequence_range()
        if first_seq is None or last_seq is None:
            raise ValueError("Cannot generate receipt for empty transcript")
        
        # Compute transcript hash
        transcript_hash = self.compute_transcript_hash()
        
        # Sign the transcript hash
        hash_bytes = bytes.fromhex(transcript_hash)
        signature_bytes = sign_data(hash_bytes, private_key)
        signature_b64 = b64e(signature_bytes)
        
        return SessionReceipt(
            type="receipt",
            peer=self.peer_fingerprint,
            first_seq=first_seq,
            last_seq=last_seq,
            transcript_sha256=transcript_hash,
            sig=signature_b64
        )


def verify_session_receipt(receipt: SessionReceipt, transcript_file: str, 
                         signer_cert_pem: str) -> bool:
    """
    Verify a session receipt against a transcript file.
    
    Args:
        receipt: SessionReceipt to verify
        transcript_file: Path to transcript file
        signer_cert_pem: Certificate of receipt signer in PEM format
        
    Returns:
        True if receipt is valid, False otherwise
    """
    try:
        from app.crypto.pki import extract_public_key
        
        # Load transcript and compute hash
        if not os.path.exists(transcript_file):
            return False
        
        # Create temporary transcript manager to compute hash
        temp_manager = TranscriptManager(transcript_file, signer_cert_pem)
        computed_hash = temp_manager.compute_transcript_hash()
        
        # Verify transcript hash matches receipt
        if computed_hash != receipt.transcript_sha256:
            return False
        
        # Verify sequence range
        first_seq, last_seq = temp_manager.get_sequence_range()
        if first_seq != receipt.first_seq or last_seq != receipt.last_seq:
            return False
        
        # Verify signature
        public_key = extract_public_key(signer_cert_pem)
        hash_bytes = bytes.fromhex(receipt.transcript_sha256)
        signature_bytes = b64d(receipt.sig)
        
        return verify_signature(hash_bytes, signature_bytes, public_key)
        
    except Exception:
        return False


def detect_transcript_tampering(transcript_file: str, original_receipt: SessionReceipt,
                              signer_cert_pem: str) -> bool:
    """
    Detect if transcript has been tampered with since receipt generation.
    
    Args:
        transcript_file: Path to transcript file
        original_receipt: Original session receipt
        signer_cert_pem: Certificate of receipt signer
        
    Returns:
        True if tampering detected, False if intact
    """
    return not verify_session_receipt(original_receipt, transcript_file, signer_cert_pem)


def create_transcript_filename(session_id: str, peer_fingerprint: str) -> str:
    """
    Create a standardized transcript filename.
    
    Args:
        session_id: Unique session identifier
        peer_fingerprint: Peer certificate fingerprint
        
    Returns:
        Transcript filename
    """
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return f"transcript_{session_id}_{peer_fingerprint[:8]}_{timestamp}.txt"


def exchange_session_receipts(transcript_manager: TranscriptManager, 
                            local_private_key: rsa.RSAPrivateKey,
                            peer_receipt: Optional[SessionReceipt] = None) -> Tuple[SessionReceipt, bool]:
    """
    Handle session receipt exchange between client and server.
    
    Args:
        transcript_manager: TranscriptManager instance
        local_private_key: Local private key for signing receipt
        peer_receipt: Optional peer receipt to verify
        
    Returns:
        Tuple of (local_receipt, peer_receipt_valid)
    """
    # Generate local receipt
    local_receipt = transcript_manager.generate_session_receipt(local_private_key)
    
    # Verify peer receipt if provided
    peer_receipt_valid = False
    if peer_receipt is not None:
        peer_receipt_valid = verify_session_receipt(
            peer_receipt, 
            transcript_manager.transcript_file,
            # Note: In practice, you'd need the peer's certificate PEM
            # This is a placeholder - actual implementation would need peer cert
            ""  
        )
    
    return local_receipt, peer_receipt_valid


def save_receipt_to_file(receipt: SessionReceipt, receipt_file: str) -> None:
    """
    Save session receipt to file for offline verification.
    
    Args:
        receipt: SessionReceipt to save
        receipt_file: Path to receipt file
    """
    os.makedirs(os.path.dirname(receipt_file), exist_ok=True)
    
    with open(receipt_file, 'w', encoding='utf-8') as f:
        f.write(receipt.model_dump_json(indent=2))


def load_receipt_from_file(receipt_file: str) -> SessionReceipt:
    """
    Load session receipt from file.
    
    Args:
        receipt_file: Path to receipt file
        
    Returns:
        SessionReceipt object
        
    Raises:
        ValueError: If file doesn't exist or is invalid
    """
    if not os.path.exists(receipt_file):
        raise ValueError(f"Receipt file not found: {receipt_file}")
    
    with open(receipt_file, 'r', encoding='utf-8') as f:
        receipt_data = f.read()
    
    try:
        if hasattr(SessionReceipt, 'model_validate_json'):
            # Pydantic v2
            return SessionReceipt.model_validate_json(receipt_data)
        else:
            # Pydantic v1 fallback
            return SessionReceipt.parse_raw(receipt_data)
    except Exception as e:
        raise ValueError(f"Invalid receipt file format: {e}")


def create_receipt_filename(session_id: str, peer_fingerprint: str, 
                          receipt_type: str = "local") -> str:
    """
    Create a standardized receipt filename.
    
    Args:
        session_id: Unique session identifier
        peer_fingerprint: Peer certificate fingerprint
        receipt_type: Type of receipt ("local" or "peer")
        
    Returns:
        Receipt filename
    """
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return f"receipt_{receipt_type}_{session_id}_{peer_fingerprint[:8]}_{timestamp}.json"


class OfflineVerifier:
    """
    Offline verification system for transcript integrity and non-repudiation.
    
    This class provides comprehensive verification capabilities that can be used
    independently of the chat system to verify transcript integrity and authenticity.
    """
    
    def __init__(self, ca_cert_pem: str):
        """
        Initialize offline verifier with CA certificate.
        
        Args:
            ca_cert_pem: Root CA certificate in PEM format
        """
        self.ca_cert_pem = ca_cert_pem
    
    def verify_transcript_integrity(self, transcript_file: str, receipt: SessionReceipt,
                                  signer_cert_pem: str) -> dict:
        """
        Comprehensive transcript integrity verification.
        
        Args:
            transcript_file: Path to transcript file
            receipt: Session receipt to verify against
            signer_cert_pem: Certificate of receipt signer
            
        Returns:
            Dictionary with verification results
        """
        result = {
            'valid': False,
            'errors': [],
            'warnings': [],
            'details': {}
        }
        
        try:
            # 1. Verify transcript file exists
            if not os.path.exists(transcript_file):
                result['errors'].append(f"Transcript file not found: {transcript_file}")
                return result
            
            # 2. Verify signer certificate
            from app.crypto.pki import validate_certificate, get_certificate_fingerprint
            
            try:
                validate_certificate(signer_cert_pem, self.ca_cert_pem)
                result['details']['signer_cert_valid'] = True
            except Exception as e:
                result['errors'].append(f"Invalid signer certificate: {e}")
                result['details']['signer_cert_valid'] = False
                return result
            
            # 3. Create transcript manager and verify receipt
            temp_manager = TranscriptManager(transcript_file, signer_cert_pem)
            
            # 4. Verify transcript hash
            computed_hash = temp_manager.compute_transcript_hash()
            if computed_hash != receipt.transcript_sha256:
                result['errors'].append(
                    f"Transcript hash mismatch. Expected: {receipt.transcript_sha256}, "
                    f"Computed: {computed_hash}"
                )
                result['details']['hash_match'] = False
                return result
            
            result['details']['hash_match'] = True
            result['details']['transcript_hash'] = computed_hash
            
            # 5. Verify sequence range
            first_seq, last_seq = temp_manager.get_sequence_range()
            if first_seq != receipt.first_seq or last_seq != receipt.last_seq:
                result['errors'].append(
                    f"Sequence range mismatch. Receipt: {receipt.first_seq}-{receipt.last_seq}, "
                    f"Transcript: {first_seq}-{last_seq}"
                )
                result['details']['sequence_match'] = False
                return result
            
            result['details']['sequence_match'] = True
            result['details']['sequence_range'] = (first_seq, last_seq)
            
            # 6. Verify receipt signature
            receipt_valid = verify_session_receipt(receipt, transcript_file, signer_cert_pem)
            if not receipt_valid:
                result['errors'].append("Receipt signature verification failed")
                result['details']['signature_valid'] = False
                return result
            
            result['details']['signature_valid'] = True
            
            # 7. Verify peer fingerprint consistency
            signer_fingerprint = get_certificate_fingerprint(signer_cert_pem)
            if receipt.peer != signer_fingerprint:
                result['warnings'].append(
                    f"Peer fingerprint mismatch. Receipt: {receipt.peer}, "
                    f"Signer: {signer_fingerprint}"
                )
            
            result['details']['peer_fingerprint'] = receipt.peer
            result['details']['signer_fingerprint'] = signer_fingerprint
            
            # 8. Additional transcript analysis
            transcript_lines = temp_manager.get_transcript_lines()
            result['details']['message_count'] = len(transcript_lines)
            
            if transcript_lines:
                # Check for sequence number gaps or duplicates
                sequence_numbers = []
                for line in transcript_lines:
                    parts = line.split('|')
                    if len(parts) >= 1:
                        try:
                            seqno = int(parts[0])
                            sequence_numbers.append(seqno)
                        except ValueError:
                            result['warnings'].append(f"Invalid sequence number in line: {line}")
                
                # Check for gaps
                if sequence_numbers:
                    sequence_numbers.sort()
                    expected_range = list(range(min(sequence_numbers), max(sequence_numbers) + 1))
                    missing_seqnos = set(expected_range) - set(sequence_numbers)
                    if missing_seqnos:
                        result['warnings'].append(f"Missing sequence numbers: {sorted(missing_seqnos)}")
                    
                    # Check for duplicates
                    duplicates = [x for x in sequence_numbers if sequence_numbers.count(x) > 1]
                    if duplicates:
                        result['warnings'].append(f"Duplicate sequence numbers: {sorted(set(duplicates))}")
            
            # If we get here, verification passed
            result['valid'] = True
            
        except Exception as e:
            result['errors'].append(f"Verification failed with exception: {e}")
        
        return result
    
    def verify_session_pair(self, transcript_file_1: str, receipt_1: SessionReceipt,
                          signer_cert_1: str, transcript_file_2: str, 
                          receipt_2: SessionReceipt, signer_cert_2: str) -> dict:
        """
        Verify a pair of transcripts and receipts from both parties in a session.
        
        Args:
            transcript_file_1: First party's transcript file
            receipt_1: First party's receipt
            signer_cert_1: First party's certificate
            transcript_file_2: Second party's transcript file
            receipt_2: Second party's receipt
            signer_cert_2: Second party's certificate
            
        Returns:
            Dictionary with cross-verification results
        """
        result = {
            'valid': False,
            'party1_valid': False,
            'party2_valid': False,
            'cross_check_valid': False,
            'errors': [],
            'warnings': []
        }
        
        # Verify each party individually
        party1_result = self.verify_transcript_integrity(transcript_file_1, receipt_1, signer_cert_1)
        party2_result = self.verify_transcript_integrity(transcript_file_2, receipt_2, signer_cert_2)
        
        result['party1_valid'] = party1_result['valid']
        result['party2_valid'] = party2_result['valid']
        
        if not party1_result['valid']:
            result['errors'].extend([f"Party 1: {e}" for e in party1_result['errors']])
        
        if not party2_result['valid']:
            result['errors'].extend([f"Party 2: {e}" for e in party2_result['errors']])
        
        # Cross-check if both are individually valid
        if party1_result['valid'] and party2_result['valid']:
            try:
                # Check sequence ranges match
                if (party1_result['details']['sequence_range'] != 
                    party2_result['details']['sequence_range']):
                    result['warnings'].append("Sequence ranges don't match between parties")
                
                # Check message counts match
                if (party1_result['details']['message_count'] != 
                    party2_result['details']['message_count']):
                    result['warnings'].append("Message counts don't match between parties")
                
                result['cross_check_valid'] = True
                
            except Exception as e:
                result['errors'].append(f"Cross-check failed: {e}")
        
        result['valid'] = result['party1_valid'] and result['party2_valid'] and result['cross_check_valid']
        
        return result


def run_offline_verification(transcript_file: str, receipt_file: str, 
                           signer_cert_file: str, ca_cert_file: str) -> None:
    """
    Command-line offline verification utility.
    
    Args:
        transcript_file: Path to transcript file
        receipt_file: Path to receipt file
        signer_cert_file: Path to signer certificate file
        ca_cert_file: Path to CA certificate file
    """
    try:
        # Load files
        with open(ca_cert_file, 'r') as f:
            ca_cert_pem = f.read()
        
        with open(signer_cert_file, 'r') as f:
            signer_cert_pem = f.read()
        
        receipt = load_receipt_from_file(receipt_file)
        
        # Run verification
        verifier = OfflineVerifier(ca_cert_pem)
        result = verifier.verify_transcript_integrity(transcript_file, receipt, signer_cert_pem)
        
        # Print results
        print(f"Transcript Verification Results")
        print(f"==============================")
        print(f"Valid: {result['valid']}")
        
        if result['errors']:
            print(f"\nErrors:")
            for error in result['errors']:
                print(f"  - {error}")
        
        if result['warnings']:
            print(f"\nWarnings:")
            for warning in result['warnings']:
                print(f"  - {warning}")
        
        if result['details']:
            print(f"\nDetails:")
            for key, value in result['details'].items():
                print(f"  {key}: {value}")
        
    except Exception as e:
        print(f"Verification failed: {e}")


def detect_tampering_comprehensive(transcript_file: str, receipt: SessionReceipt,
                                 signer_cert_pem: str, ca_cert_pem: str) -> dict:
    """
    Comprehensive tampering detection with detailed analysis.
    
    Args:
        transcript_file: Path to transcript file
        receipt: Original session receipt
        signer_cert_pem: Signer certificate in PEM format
        ca_cert_pem: CA certificate in PEM format
        
    Returns:
        Dictionary with tampering analysis results
    """
    verifier = OfflineVerifier(ca_cert_pem)
    result = verifier.verify_transcript_integrity(transcript_file, receipt, signer_cert_pem)
    
    tampering_result = {
        'tampered': not result['valid'],
        'tampering_indicators': [],
        'integrity_score': 0.0,
        'verification_details': result
    }
    
    if not result['valid']:
        # Analyze specific tampering indicators
        if not result['details'].get('hash_match', True):
            tampering_result['tampering_indicators'].append('Transcript hash mismatch')
        
        if not result['details'].get('signature_valid', True):
            tampering_result['tampering_indicators'].append('Invalid receipt signature')
        
        if not result['details'].get('sequence_match', True):
            tampering_result['tampering_indicators'].append('Sequence range mismatch')
        
        if not result['details'].get('signer_cert_valid', True):
            tampering_result['tampering_indicators'].append('Invalid signer certificate')
    
    # Calculate integrity score (0.0 = completely tampered, 1.0 = fully intact)
    checks = ['hash_match', 'signature_valid', 'sequence_match', 'signer_cert_valid']
    passed_checks = sum(1 for check in checks if result['details'].get(check, False))
    tampering_result['integrity_score'] = passed_checks / len(checks)
    
    return tampering_result
