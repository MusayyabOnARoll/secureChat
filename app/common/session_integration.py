"""
Session integration module for SecureChat system.
Integrates session management, control plane, and sequence management.
"""

from typing import Optional, Dict, Any, Tuple
import secrets

from app.common.session import SessionState, SessionManager, generate_session_id
from app.common.control_plane import ControlPlaneProtocol
from app.common.sequence import SequenceManager, MessageSequencer
from app.crypto.dh import DHKeyExchange


class IntegratedSessionManager:
    """
    Integrated session manager that combines all session-related functionality.
    
    Provides a unified interface for managing sessions, control plane operations,
    and sequence number tracking.
    """
    
    def __init__(self, is_server: bool = False):
        """
        Initialize integrated session manager.
        
        Args:
            is_server: True if this is a server instance, False for client
        """
        self.is_server = is_server
        self.session_manager = SessionManager()
        self.sequence_manager = SequenceManager()
        self.message_sequencer = MessageSequencer(self.sequence_manager)
        
        # Control plane protocols per session
        self._control_protocols: Dict[str, ControlPlaneProtocol] = {}
        
        # DH key exchanges for main session keys
        self._dh_exchanges: Dict[str, DHKeyExchange] = {}
    
    def create_new_session(self, peer_id: Optional[str] = None) -> Tuple[str, SessionState]:
        """
        Create a new integrated session.
        
        Args:
            peer_id: Optional peer identifier
            
        Returns:
            Tuple of (session_id, SessionState)
        """
        session_id = generate_session_id()
        
        # Create session state
        session = self.session_manager.create_session(session_id, peer_id)
        
        # Create sequence state
        self.sequence_manager.create_session(session_id)
        
        # Create control plane protocol
        self._control_protocols[session_id] = ControlPlaneProtocol()
        
        return session_id, session
    
    def get_session(self, session_id: str) -> Optional[SessionState]:
        """Get session by ID."""
        return self.session_manager.get_session(session_id)
    
    def get_control_protocol(self, session_id: str) -> Optional[ControlPlaneProtocol]:
        """Get control plane protocol for session."""
        return self._control_protocols.get(session_id)
    
    def initiate_control_plane(self, session_id: str) -> Dict[str, Any]:
        """
        Initiate Control Plane temporary key exchange.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Initial DH message dictionary
        """
        control_protocol = self._control_protocols.get(session_id)
        if not control_protocol:
            raise ValueError(f"No control protocol for session {session_id}")
        
        return control_protocol.create_temp_dh_init()
    
    def handle_control_plane_init(self, session_id: str, msg_data: Dict[str, Any]) -> Tuple[Dict[str, Any], bytes]:
        """
        Handle Control Plane initialization (server side).
        
        Args:
            session_id: Session identifier
            msg_data: Initial DH message data
            
        Returns:
            Tuple of (response message, temporary key)
        """
        control_protocol = self._control_protocols.get(session_id)
        if not control_protocol:
            raise ValueError(f"No control protocol for session {session_id}")
        
        response_msg, temp_key = control_protocol.handle_temp_dh_init(msg_data)
        
        # Store temporary key in session
        session = self.get_session(session_id)
        if session:
            session.temp_key = temp_key
        
        return response_msg, temp_key
    
    def complete_control_plane(self, session_id: str, response_data: Dict[str, Any]) -> bytes:
        """
        Complete Control Plane key exchange (client side).
        
        Args:
            session_id: Session identifier
            response_data: Server response message data
            
        Returns:
            Derived temporary key
        """
        control_protocol = self._control_protocols.get(session_id)
        if not control_protocol:
            raise ValueError(f"No control protocol for session {session_id}")
        
        temp_key = control_protocol.handle_temp_dh_response(response_data)
        
        # Store temporary key in session
        session = self.get_session(session_id)
        if session:
            session.temp_key = temp_key
        
        return temp_key
    
    def encrypt_credentials(self, session_id: str, email: str, password: str, 
                          username: Optional[str] = None) -> Dict[str, Any]:
        """
        Encrypt user credentials using Control Plane.
        
        Args:
            session_id: Session identifier
            email: User email
            password: User password
            username: Username (for registration)
            
        Returns:
            Encrypted credentials message
        """
        control_protocol = self._control_protocols.get(session_id)
        if not control_protocol:
            raise ValueError(f"No control protocol for session {session_id}")
        
        if username:
            return control_protocol.create_encrypted_register(email, username, password)
        else:
            return control_protocol.create_encrypted_login(email, password)
    
    def decrypt_credentials(self, session_id: str, encrypted_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Decrypt user credentials using Control Plane.
        
        Args:
            session_id: Session identifier
            encrypted_data: Encrypted credentials message
            
        Returns:
            Decrypted credentials
        """
        control_protocol = self._control_protocols.get(session_id)
        if not control_protocol:
            raise ValueError(f"No control protocol for session {session_id}")
        
        return control_protocol.handle_encrypted_credentials(encrypted_data)
    
    def initiate_session_key_exchange(self, session_id: str) -> Dict[str, Any]:
        """
        Initiate main session key DH exchange.
        
        Args:
            session_id: Session identifier
            
        Returns:
            DH client message
        """
        from app.crypto.dh import get_default_parameters
        from app.common.protocol import DHClientMessage
        
        # Create DH exchange
        p, g = get_default_parameters()
        dh_exchange = DHKeyExchange(p, g)
        self._dh_exchanges[session_id] = dh_exchange
        
        # Generate our keypair
        our_public = dh_exchange.generate_keypair()
        
        # Create DH client message
        dh_msg = DHClientMessage(
            type="dh_client",
            g=g,
            p=p,
            A=our_public
        )
        
        return dh_msg.dict()
    
    def handle_session_key_exchange(self, session_id: str, dh_client_data: Dict[str, Any]) -> Tuple[Dict[str, Any], bytes]:
        """
        Handle session key DH exchange (server side).
        
        Args:
            session_id: Session identifier
            dh_client_data: DH client message data
            
        Returns:
            Tuple of (DH server response, session key)
        """
        from app.common.protocol import DHClientMessage, DHServerMessage
        from app.crypto.dh import DHKeyExchange
        
        # Parse client message
        dh_client = DHClientMessage(**dh_client_data)
        
        # Create DH exchange with client's parameters
        dh_exchange = DHKeyExchange(dh_client.p, dh_client.g)
        self._dh_exchanges[session_id] = dh_exchange
        
        # Generate our keypair
        our_public = dh_exchange.generate_keypair()
        
        # Compute session key
        session_key = dh_exchange.compute_session_key(dh_client.A)
        
        # Store session key
        session = self.get_session(session_id)
        if session:
            session.session_key = session_key
            session.is_key_established = True
        
        # Create response
        dh_response = DHServerMessage(
            type="dh_server",
            B=our_public
        )
        
        return dh_response.dict(), session_key
    
    def complete_session_key_exchange(self, session_id: str, dh_server_data: Dict[str, Any]) -> bytes:
        """
        Complete session key DH exchange (client side).
        
        Args:
            session_id: Session identifier
            dh_server_data: DH server response data
            
        Returns:
            Derived session key
        """
        from app.common.protocol import DHServerMessage
        
        # Parse server response
        dh_server = DHServerMessage(**dh_server_data)
        
        # Get our DH exchange
        dh_exchange = self._dh_exchanges.get(session_id)
        if not dh_exchange:
            raise ValueError(f"No DH exchange for session {session_id}")
        
        # Compute session key
        session_key = dh_exchange.compute_session_key(dh_server.B)
        
        # Store session key
        session = self.get_session(session_id)
        if session:
            session.session_key = session_key
            session.is_key_established = True
        
        return session_key
    
    def create_message_metadata(self, session_id: str) -> Tuple[int, int]:
        """
        Create sequence number and timestamp for new message.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Tuple of (sequence_number, timestamp)
        """
        return self.message_sequencer.create_message_metadata(session_id)
    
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
        return self.message_sequencer.validate_message_metadata(session_id, seqno, timestamp)
    
    def cleanup_session(self, session_id: str):
        """
        Clean up all resources for a session.
        
        Args:
            session_id: Session identifier
        """
        # Cleanup control plane
        if session_id in self._control_protocols:
            self._control_protocols[session_id].cleanup()
            del self._control_protocols[session_id]
        
        # Remove DH exchange
        if session_id in self._dh_exchanges:
            del self._dh_exchanges[session_id]
        
        # Remove session and sequence state
        self.session_manager.remove_session(session_id)
        self.sequence_manager.remove_session(session_id)
    
    def get_session_stats(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Get comprehensive session statistics.
        
        Args:
            session_id: Session identifier
            
        Returns:
            Dictionary with session statistics or None if not found
        """
        session = self.get_session(session_id)
        if not session:
            return None
        
        sequence_stats = self.sequence_manager.get_session_stats(session_id)
        
        return {
            "session_id": session_id,
            "peer_id": session.peer_id,
            "is_authenticated": session.is_authenticated,
            "is_key_established": session.is_key_established,
            "session_start_time": session.session_start_time,
            "last_activity": session.last_activity,
            "message_count": session.message_count,
            "sequence_stats": sequence_stats
        }