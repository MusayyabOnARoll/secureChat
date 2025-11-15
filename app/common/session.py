"""
Session management for SecureChat system.
Handles session state, key storage, and peer certificate management.
"""

import time
from dataclasses import dataclass, field
from typing import Optional, Dict, Any
from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib


@dataclass
class SessionState:
    """
    Represents the state of a secure chat session.
    
    Manages session keys, sequence numbers, peer certificates,
    and other session-specific data.
    """
    
    # Session identification
    session_id: str
    peer_id: Optional[str] = None
    
    # Cryptographic state
    session_key: Optional[bytes] = None
    temp_key: Optional[bytes] = None  # For Control Plane encryption
    
    # Certificate management
    peer_certificate: Optional[str] = None  # PEM format
    peer_cert_fingerprint: Optional[str] = None
    own_certificate: Optional[str] = None  # PEM format
    
    # Sequence tracking
    send_sequence: int = 0
    recv_sequence: int = 0
    
    # Session metadata
    is_authenticated: bool = False
    is_key_established: bool = False
    session_start_time: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)
    
    # Transcript tracking
    transcript_file: Optional[str] = None
    message_count: int = 0
    
    def increment_send_sequence(self) -> int:
        """
        Increment and return the next send sequence number.
        
        Returns:
            Next sequence number to use for outgoing messages
        """
        self.send_sequence += 1
        self.update_activity()
        return self.send_sequence
    
    def validate_recv_sequence(self, seqno: int) -> bool:
        """
        Validate incoming sequence number for replay protection.
        
        Args:
            seqno: Received sequence number
            
        Returns:
            True if sequence number is valid (greater than last received)
        """
        if seqno <= self.recv_sequence:
            return False
        
        self.recv_sequence = seqno
        self.update_activity()
        return True
    
    def update_activity(self):
        """Update last activity timestamp."""
        self.last_activity = time.time()
    
    def set_peer_certificate(self, cert_pem: str):
        """
        Set peer certificate and compute fingerprint.
        
        Args:
            cert_pem: Peer certificate in PEM format
        """
        self.peer_certificate = cert_pem
        self.peer_cert_fingerprint = self._compute_cert_fingerprint(cert_pem)
    
    def _compute_cert_fingerprint(self, cert_pem: str) -> str:
        """
        Compute SHA-256 fingerprint of certificate.
        
        Args:
            cert_pem: Certificate in PEM format
            
        Returns:
            Hex-encoded SHA-256 fingerprint
        """
        # Remove PEM headers and decode base64
        cert_lines = cert_pem.strip().split('\n')
        cert_data = ''.join(line for line in cert_lines 
                           if not line.startswith('-----'))
        
        import base64
        cert_bytes = base64.b64decode(cert_data)
        
        # Compute SHA-256 fingerprint
        fingerprint = hashlib.sha256(cert_bytes).hexdigest()
        return fingerprint
    
    def is_session_valid(self, timeout_seconds: int = 3600) -> bool:
        """
        Check if session is still valid based on timeout.
        
        Args:
            timeout_seconds: Session timeout in seconds (default: 1 hour)
            
        Returns:
            True if session is still valid
        """
        current_time = time.time()
        return (current_time - self.last_activity) < timeout_seconds
    
    def clear_sensitive_data(self):
        """Clear sensitive cryptographic material from memory."""
        if self.session_key:
            # Overwrite key bytes with zeros
            self.session_key = b'\x00' * len(self.session_key)
            self.session_key = None
        
        if self.temp_key:
            self.temp_key = b'\x00' * len(self.temp_key)
            self.temp_key = None


class SessionManager:
    """
    Manages multiple chat sessions.
    
    Handles session creation, lookup, cleanup, and state management
    for both client and server applications.
    """
    
    def __init__(self):
        """Initialize session manager."""
        self._sessions: Dict[str, SessionState] = {}
        self._peer_to_session: Dict[str, str] = {}  # peer_id -> session_id mapping
    
    def create_session(self, session_id: str, peer_id: Optional[str] = None) -> SessionState:
        """
        Create a new session.
        
        Args:
            session_id: Unique session identifier
            peer_id: Optional peer identifier
            
        Returns:
            New SessionState object
            
        Raises:
            ValueError: If session_id already exists
        """
        if session_id in self._sessions:
            raise ValueError(f"Session {session_id} already exists")
        
        session = SessionState(session_id=session_id, peer_id=peer_id)
        self._sessions[session_id] = session
        
        if peer_id:
            self._peer_to_session[peer_id] = session_id
        
        return session
    
    def get_session(self, session_id: str) -> Optional[SessionState]:
        """
        Get session by ID.
        
        Args:
            session_id: Session identifier
            
        Returns:
            SessionState object or None if not found
        """
        return self._sessions.get(session_id)
    
    def get_session_by_peer(self, peer_id: str) -> Optional[SessionState]:
        """
        Get session by peer ID.
        
        Args:
            peer_id: Peer identifier
            
        Returns:
            SessionState object or None if not found
        """
        session_id = self._peer_to_session.get(peer_id)
        if session_id:
            return self._sessions.get(session_id)
        return None
    
    def remove_session(self, session_id: str) -> bool:
        """
        Remove and cleanup session.
        
        Args:
            session_id: Session identifier
            
        Returns:
            True if session was removed, False if not found
        """
        session = self._sessions.get(session_id)
        if not session:
            return False
        
        # Clear sensitive data
        session.clear_sensitive_data()
        
        # Remove from mappings
        if session.peer_id and session.peer_id in self._peer_to_session:
            del self._peer_to_session[session.peer_id]
        
        del self._sessions[session_id]
        return True
    
    def cleanup_expired_sessions(self, timeout_seconds: int = 3600):
        """
        Remove expired sessions.
        
        Args:
            timeout_seconds: Session timeout in seconds
        """
        expired_sessions = []
        
        for session_id, session in self._sessions.items():
            if not session.is_session_valid(timeout_seconds):
                expired_sessions.append(session_id)
        
        for session_id in expired_sessions:
            self.remove_session(session_id)
    
    def get_active_sessions(self) -> Dict[str, SessionState]:
        """
        Get all active sessions.
        
        Returns:
            Dictionary of session_id -> SessionState
        """
        return self._sessions.copy()
    
    def session_count(self) -> int:
        """
        Get number of active sessions.
        
        Returns:
            Number of active sessions
        """
        return len(self._sessions)


# Global session manager instances
client_session_manager = SessionManager()
server_session_manager = SessionManager()


def generate_session_id() -> str:
    """
    Generate a unique session ID.
    
    Returns:
        Unique session identifier
    """
    import secrets
    return secrets.token_hex(16)


def validate_timestamp(timestamp: int, tolerance_seconds: int = 300) -> bool:
    """
    Validate message timestamp for replay protection.
    
    Args:
        timestamp: Unix timestamp to validate
        tolerance_seconds: Allowed time skew in seconds (default: 5 minutes)
        
    Returns:
        True if timestamp is within acceptable range
    """
    current_time = int(time.time())
    time_diff = abs(current_time - timestamp)
    
    return time_diff <= tolerance_seconds