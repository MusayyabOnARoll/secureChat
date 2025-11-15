"""
Sequence number management for SecureChat system.
Implements replay attack prevention through sequence number validation.
"""

import time
import threading
from typing import Dict, Set, Optional, Tuple
from dataclasses import dataclass, field


@dataclass
class SequenceState:
    """
    Tracks sequence number state for a session.
    """
    send_sequence: int = 0
    recv_sequence: int = 0
    last_timestamp: int = 0
    session_start_time: int = field(default_factory=lambda: int(time.time()))
    
    def __post_init__(self):
        """Initialize timestamp if not set."""
        if self.last_timestamp == 0:
            self.last_timestamp = self.session_start_time


class SequenceManager:
    """
    Manages sequence numbers and timestamp validation for replay protection.
    
    Implements strict sequence number ordering and timestamp validation
    to prevent replay attacks as specified in requirements 5.1, 5.2, 5.3.
    """
    
    def __init__(self, timestamp_tolerance: int = 300):
        """
        Initialize sequence manager.
        
        Args:
            timestamp_tolerance: Maximum allowed timestamp skew in seconds (default: 5 minutes)
        """
        self.timestamp_tolerance = timestamp_tolerance
        self._session_states: Dict[str, SequenceState] = {}
        self._used_nonces: Set[str] = set()
        self._lock = threading.RLock()
    
    def create_session(self, session_id: str) -> SequenceState:
        """
        Create sequence state for a new session.
        
        Args:
            session_id: Unique session identifier
            
        Returns:
            New SequenceState object
            
        Raises:
            ValueError: If session already exists
        """
        with self._lock:
            if session_id in self._session_states:
                raise ValueError(f"Session {session_id} already exists")
            
            state = SequenceState()
            self._session_states[session_id] = state
            return state
    
    def get_session_state(self, session_id: str) -> Optional[SequenceState]:
        """
        Get sequence state for a session.
        
        Args:
            session_id: Session identifier
            
        Returns:
            SequenceState object or None if not found
        """
        with self._lock:
            return self._session_states.get(session_id)
    
    def remove_session(self, session_id: str) -> bool:
        """
        Remove session sequence state.
        
        Args:
            session_id: Session identifier
            
        Returns:
            True if session was removed, False if not found
        """
        with self._lock:
            if session_id in self._session_states:
                del self._session_states[session_id]
                return True
            return False
    
    def get_next_send_sequence(self, session_id: str) -> int:
        """
        Get next sequence number for outgoing message.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Next sequence number to use
            
        Raises:
            ValueError: If session not found
        """
        with self._lock:
            state = self._session_states.get(session_id)
            if not state:
                raise ValueError(f"Session {session_id} not found")
            
            state.send_sequence += 1
            return state.send_sequence
    
    def validate_recv_sequence(self, session_id: str, seqno: int, timestamp: int) -> Tuple[bool, str]:
        """
        Validate incoming message sequence number and timestamp.
        
        Args:
            session_id: Session identifier
            seqno: Received sequence number
            timestamp: Message timestamp (Unix time)
            
        Returns:
            Tuple of (is_valid, error_message)
            
        Raises:
            ValueError: If session not found
        """
        with self._lock:
            state = self._session_states.get(session_id)
            if not state:
                raise ValueError(f"Session {session_id} not found")
            
            # Validate sequence number ordering
            if seqno <= state.recv_sequence:
                return False, f"REPLAY: Sequence number {seqno} <= last received {state.recv_sequence}"
            
            # Validate timestamp
            current_time = int(time.time())
            time_diff = abs(current_time - timestamp)
            
            if time_diff > self.timestamp_tolerance:
                return False, f"REPLAY: Timestamp {timestamp} outside tolerance (diff: {time_diff}s)"
            
            # Validate timestamp ordering (should be >= last timestamp)
            if timestamp < state.last_timestamp:
                return False, f"REPLAY: Timestamp {timestamp} < last timestamp {state.last_timestamp}"
            
            # Update state if validation passes
            state.recv_sequence = seqno
            state.last_timestamp = timestamp
            
            return True, ""
    
    def validate_timestamp_only(self, timestamp: int) -> Tuple[bool, str]:
        """
        Validate timestamp without session context.
        
        Args:
            timestamp: Unix timestamp to validate
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        current_time = int(time.time())
        time_diff = abs(current_time - timestamp)
        
        if time_diff > self.timestamp_tolerance:
            return False, f"Timestamp {timestamp} outside tolerance (diff: {time_diff}s)"
        
        return True, ""
    
    def add_used_nonce(self, nonce: str) -> bool:
        """
        Add nonce to used set for replay protection.
        
        Args:
            nonce: Nonce string to track
            
        Returns:
            True if nonce was fresh, False if already used
        """
        with self._lock:
            if nonce in self._used_nonces:
                return False
            
            self._used_nonces.add(nonce)
            return True
    
    def cleanup_old_nonces(self, max_age_seconds: int = 3600):
        """
        Clean up old nonces to prevent memory growth.
        
        Note: This is a simplified cleanup. In production, you'd want
        to track nonce timestamps for more precise cleanup.
        
        Args:
            max_age_seconds: Maximum age for nonces (default: 1 hour)
        """
        with self._lock:
            # For simplicity, clear all nonces periodically
            # In production, implement timestamp-based cleanup
            if len(self._used_nonces) > 10000:  # Arbitrary threshold
                self._used_nonces.clear()
    
    def get_session_stats(self, session_id: str) -> Optional[Dict[str, int]]:
        """
        Get session statistics.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Dictionary with session stats or None if not found
        """
        with self._lock:
            state = self._session_states.get(session_id)
            if not state:
                return None
            
            current_time = int(time.time())
            return {
                "send_sequence": state.send_sequence,
                "recv_sequence": state.recv_sequence,
                "session_duration": current_time - state.session_start_time,
                "last_timestamp": state.last_timestamp,
                "session_start_time": state.session_start_time
            }


class MessageSequencer:
    """
    Helper class for creating and validating sequenced messages.
    
    Provides high-level interface for sequence number management
    in the context of chat messages.
    """
    
    def __init__(self, sequence_manager: SequenceManager):
        """
        Initialize message sequencer.
        
        Args:
            sequence_manager: SequenceManager instance
        """
        self.sequence_manager = sequence_manager
    
    def create_message_metadata(self, session_id: str) -> Tuple[int, int]:
        """
        Create sequence number and timestamp for new message.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Tuple of (sequence_number, timestamp)
        """
        seqno = self.sequence_manager.get_next_send_sequence(session_id)
        timestamp = int(time.time())
        
        return seqno, timestamp
    
    def validate_message_metadata(self, session_id: str, seqno: int, timestamp: int) -> Tuple[bool, str]:
        """
        Validate incoming message metadata.
        
        Args:
            session_id: Session identifier
            seqno: Message sequence number
            timestamp: Message timestamp
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        return self.sequence_manager.validate_recv_sequence(session_id, seqno, timestamp)
    
    def reset_session_sequences(self, session_id: str):
        """
        Reset sequence numbers for a session (e.g., after reconnection).
        
        Args:
            session_id: Session identifier
        """
        self.sequence_manager.remove_session(session_id)
        self.sequence_manager.create_session(session_id)


def create_message_hash_input(seqno: int, timestamp: int, ciphertext: bytes) -> bytes:
    """
    Create input for message hash computation.
    
    Implements the hash input format: seqno || timestamp || ciphertext
    as specified in requirement 4.2.
    
    Args:
        seqno: Sequence number
        timestamp: Unix timestamp
        ciphertext: Encrypted message content
        
    Returns:
        Bytes to be hashed
    """
    # Convert sequence number and timestamp to big-endian bytes
    seqno_bytes = seqno.to_bytes(8, byteorder='big')
    timestamp_bytes = timestamp.to_bytes(8, byteorder='big')
    
    # Concatenate: seqno || timestamp || ciphertext
    hash_input = seqno_bytes + timestamp_bytes + ciphertext
    
    return hash_input


def validate_sequence_ordering(current_seq: int, last_seq: int) -> bool:
    """
    Validate that sequence numbers are strictly increasing.
    
    Args:
        current_seq: Current sequence number
        last_seq: Last received sequence number
        
    Returns:
        True if ordering is valid
    """
    return current_seq > last_seq


def validate_timestamp_freshness(timestamp: int, tolerance_seconds: int = 300) -> bool:
    """
    Validate that timestamp is within acceptable range.
    
    Args:
        timestamp: Unix timestamp to validate
        tolerance_seconds: Maximum allowed time skew
        
    Returns:
        True if timestamp is fresh
    """
    current_time = int(time.time())
    time_diff = abs(current_time - timestamp)
    
    return time_diff <= tolerance_seconds


# Global sequence managers for client and server
client_sequence_manager = SequenceManager()
server_sequence_manager = SequenceManager()

# Message sequencers
client_sequencer = MessageSequencer(client_sequence_manager)
server_sequencer = MessageSequencer(server_sequence_manager)