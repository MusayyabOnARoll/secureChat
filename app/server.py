"""
SecureChat Server Application
TCP server with PKI authentication, user management, and encrypted messaging.
"""

import socket
import threading
import json
import sys
import os
import time
import signal
from typing import Dict, Optional, Set, Any
from dataclasses import dataclass

from app.common.protocol import (
    HelloMessage, ServerHelloMessage, DHClientMessage, DHServerMessage,
    ChatMessage, SessionReceipt, ErrorMessage
)
from app.common.utils import (
    serialize_message, deserialize_message, generate_nonce, now_ms, b64e, b64d
)
from app.common.session import SessionState, generate_session_id, server_session_manager
from app.common.control_plane import ControlPlaneProtocol
from app.crypto.pki import validate_certificate, extract_public_key, get_certificate_fingerprint
from app.crypto.dh import DHKeyExchange, get_default_parameters
from app.common.message_crypto import SecureMessageHandler
from app.common.sequence import server_sequence_manager
from app.storage.transcript import TranscriptManager
from app.storage.db import initialize_database, register_user, authenticate_user_detailed
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


@dataclass
class ClientConnection:
    """Represents a connected client."""
    socket: socket.socket
    address: tuple
    session: SessionState
    control_plane: Optional[ControlPlaneProtocol] = None
    message_handler: Optional[SecureMessageHandler] = None
    transcript_manager: Optional[TranscriptManager] = None
    authenticated_user: Optional[str] = None  # email of authenticated user
    thread: Optional[threading.Thread] = None


class SecureChatServer:
    """
    SecureChat server implementation with multi-client support.
    
    Handles:
    - TCP connection management
    - Certificate validation
    - User authentication
    - Message routing between clients
    - Session management
    """
    
    def __init__(self, host: str = "localhost", port: int = 8443):
        """
        Initialize SecureChat server.
        
        Args:
            host: Server bind address
            port: Server port number
        """
        self.host = host
        self.port = port
        self.server_socket: Optional[socket.socket] = None
        self.running = False
        
        # Client management
        self.clients: Dict[str, ClientConnection] = {}  # session_id -> ClientConnection
        self.authenticated_clients: Dict[str, str] = {}  # email -> session_id
        self.clients_lock = threading.Lock()
        
        # Certificate paths
        self.server_cert_path = "localhost_server_cert.pem"
        self.server_key_path = "localhost_server_key.pem"
        self.ca_cert_path = "ca_cert.pem"
        
        # Load certificates
        self.server_cert_pem = self._load_certificate(self.server_cert_path)
        self.ca_cert_pem = self._load_certificate(self.ca_cert_path)
        
        # Load server private key
        self.server_private_key = self._load_private_key(self.server_key_path)
        
        print(f"Server initialized on {host}:{port}")
    
    def _load_certificate(self, cert_path: str) -> str:
        """Load certificate from file."""
        try:
            with open(cert_path, 'r') as f:
                return f.read()
        except FileNotFoundError:
            print(f"Error: Certificate file not found: {cert_path}")
            sys.exit(1)
        except Exception as e:
            print(f"Error loading certificate {cert_path}: {e}")
            sys.exit(1)
    
    def _load_private_key(self, key_path: str) -> rsa.RSAPrivateKey:
        """Load private key from file."""
        try:
            with open(key_path, 'rb') as f:
                private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None
                )
            return private_key
        except FileNotFoundError:
            print(f"Error: Private key file not found: {key_path}")
            sys.exit(1)
        except Exception as e:
            print(f"Error loading private key {key_path}: {e}")
            sys.exit(1)
    
    def start(self):
        """Start the server and begin accepting connections."""
        try:
            # Initialize database
            print("Initializing database...")
            initialize_database()
            print("Database initialized successfully")
            
            # Create server socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(10)  # Allow up to 10 pending connections
            
            self.running = True
            print(f"Server listening on {self.host}:{self.port}")
            
            # Set up signal handlers for graceful shutdown
            signal.signal(signal.SIGINT, self._signal_handler)
            signal.signal(signal.SIGTERM, self._signal_handler)
            
            # Accept connections
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    print(f"New connection from {client_address}")
                    
                    # Create client connection object
                    session_id = generate_session_id()
                    session = SessionState(session_id=session_id)
                    
                    client_conn = ClientConnection(
                        socket=client_socket,
                        address=client_address,
                        session=session
                    )
                    
                    # Store client connection
                    with self.clients_lock:
                        self.clients[session_id] = client_conn
                    
                    # Start client handler thread
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_conn,),
                        daemon=True
                    )
                    client_conn.thread = client_thread
                    client_thread.start()
                    
                except socket.error as e:
                    if self.running:
                        print(f"Socket error accepting connection: {e}")
                    break
                except Exception as e:
                    print(f"Error accepting connection: {e}")
                    
        except Exception as e:
            print(f"Failed to start server: {e}")
            sys.exit(1)
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals."""
        print(f"\nReceived signal {signum}, shutting down server...")
        self.shutdown()
    
    def shutdown(self):
        """Gracefully shutdown the server."""
        print("Shutting down server...")
        self.running = False
        
        # Close all client connections
        with self.clients_lock:
            for session_id, client_conn in self.clients.items():
                try:
                    client_conn.socket.close()
                except:
                    pass
        
        # Close server socket
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        print("Server shutdown complete")
    
    def _handle_client(self, client_conn: ClientConnection):
        """
        Handle a client connection through the complete protocol flow.
        
        Args:
            client_conn: ClientConnection object for this client
        """
        session_id = client_conn.session.session_id
        client_address = client_conn.address
        
        try:
            print(f"[{session_id[:8]}] Starting client handler for {client_address}")
            
            # Phase 1: Certificate Exchange
            if not self._perform_certificate_exchange(client_conn):
                print(f"[{session_id[:8]}] Certificate exchange failed")
                return
            
            # Phase 2: Authentication (Control Plane)
            if not self._perform_authentication(client_conn):
                print(f"[{session_id[:8]}] Authentication failed")
                return
            
            # Phase 3: Key Exchange
            if not self._perform_key_exchange(client_conn):
                print(f"[{session_id[:8]}] Key exchange failed")
                return
            
            print(f"[{session_id[:8]}] Client fully authenticated and ready for messaging")
            
            # Phase 4: Message Handling Loop
            self._handle_message_loop(client_conn)
            
        except Exception as e:
            print(f"[{session_id[:8]}] Client handler error: {e}")
        finally:
            self._cleanup_client(client_conn)
    
    def _perform_certificate_exchange(self, client_conn: ClientConnection) -> bool:
        """
        Perform mutual certificate exchange and validation.
        
        Args:
            client_conn: Client connection object
            
        Returns:
            True if certificate exchange successful
        """
        session_id = client_conn.session.session_id
        
        try:
            print(f"[{session_id[:8]}] Starting certificate exchange...")
            
            # Receive client hello
            client_hello_data = self._receive_message(client_conn.socket)
            if not client_hello_data:
                print(f"[{session_id[:8]}] Failed to receive client hello")
                return False
            
            if client_hello_data.get('type') != 'hello':
                print(f"[{session_id[:8]}] Expected hello message, got {client_hello_data.get('type')}")
                return False
            
            try:
                client_hello = HelloMessage(**client_hello_data)
            except Exception as e:
                print(f"[{session_id[:8]}] Invalid client hello message: {e}")
                self._send_error(client_conn.socket, "BAD_CERT", "Invalid hello message format")
                return False
            
            # Validate client certificate
            try:
                is_valid, client_cn = validate_certificate(
                    client_hello.cert,
                    self.ca_cert_pem,
                    expected_cn="client1"  # Expected client CN
                )
                print(f"[{session_id[:8]}] Client certificate validated (CN: {client_cn})")
                
                # Store client certificate in session
                client_conn.session.set_peer_certificate(client_hello.cert)
                print(f"[{session_id[:8]}] Client certificate fingerprint: {client_conn.session.peer_cert_fingerprint}")
                
            except Exception as e:
                print(f"[{session_id[:8]}] Client certificate validation failed: {e}")
                self._send_error(client_conn.socket, "BAD_CERT", str(e))
                return False
            
            # Send server hello with our certificate
            server_hello = ServerHelloMessage(
                type="server_hello",
                cert=self.server_cert_pem,
                nonce=generate_nonce()
            )
            
            if not self._send_message(client_conn.socket, server_hello):
                print(f"[{session_id[:8]}] Failed to send server hello")
                return False
            
            print(f"[{session_id[:8]}] Certificate exchange completed successfully")
            return True
            
        except Exception as e:
            print(f"[{session_id[:8]}] Certificate exchange error: {e}")
            return False
    
    def _perform_authentication(self, client_conn: ClientConnection) -> bool:
        """
        Perform user authentication through Control Plane.
        
        Args:
            client_conn: Client connection object
            
        Returns:
            True if authentication successful
        """
        session_id = client_conn.session.session_id
        
        try:
            print(f"[{session_id[:8]}] Starting authentication...")
            
            # Initialize Control Plane
            client_conn.control_plane = ControlPlaneProtocol()
            
            # Receive temporary DH init from client
            temp_dh_data = self._receive_message(client_conn.socket)
            if not temp_dh_data:
                print(f"[{session_id[:8]}] Failed to receive temp DH init")
                return False
            
            # Handle temporary DH exchange
            try:
                dh_response_data, temp_key = client_conn.control_plane.handle_temp_dh_init(temp_dh_data)
                
                # Send DH response
                if not self._send_message(client_conn.socket, dh_response_data):
                    print(f"[{session_id[:8]}] Failed to send temp DH response")
                    return False
                
                print(f"[{session_id[:8]}] Temporary key established for credential encryption")
                
            except Exception as e:
                print(f"[{session_id[:8]}] Temporary DH exchange failed: {e}")
                self._send_error(client_conn.socket, "AUTH_FAIL", "Key exchange failed")
                return False
            
            # Receive encrypted credentials
            encrypted_creds_data = self._receive_message(client_conn.socket)
            if not encrypted_creds_data:
                print(f"[{session_id[:8]}] Failed to receive encrypted credentials")
                return False
            
            # Decrypt and process credentials
            try:
                credentials = client_conn.control_plane.handle_encrypted_credentials(encrypted_creds_data)
                
                if credentials.get('type') == 'register':
                    return self._handle_registration(client_conn, credentials)
                elif credentials.get('type') == 'login':
                    return self._handle_login(client_conn, credentials)
                else:
                    print(f"[{session_id[:8]}] Unknown credential type: {credentials.get('type')}")
                    self._send_error(client_conn.socket, "AUTH_FAIL", "Invalid credential type")
                    return False
                    
            except Exception as e:
                print(f"[{session_id[:8]}] Credential processing failed: {e}")
                self._send_error(client_conn.socket, "AUTH_FAIL", "Credential decryption failed")
                return False
                
        except Exception as e:
            print(f"[{session_id[:8]}] Authentication error: {e}")
            return False
    
    def _handle_registration(self, client_conn: ClientConnection, credentials: Dict[str, Any]) -> bool:
        """
        Handle user registration.
        
        Args:
            client_conn: Client connection object
            credentials: Decrypted registration credentials
            
        Returns:
            True if registration successful
        """
        session_id = client_conn.session.session_id
        
        try:
            email = credentials.get('email')
            username = credentials.get('username')
            password = credentials.get('password')
            
            print(f"[{session_id[:8]}] Processing registration for {email}")
            
            # Register user in database
            success = register_user(email, username, password)
            
            if success:
                print(f"[{session_id[:8]}] Registration successful for {email}")
                client_conn.session.is_authenticated = True
                client_conn.authenticated_user = email
                
                # Add to authenticated clients
                with self.clients_lock:
                    self.authenticated_clients[email] = session_id
                
                # Send success response
                response = {"success": True, "message": "Registration successful"}
                return self._send_message(client_conn.socket, response)
            else:
                print(f"[{session_id[:8]}] Registration failed for {email} - user already exists")
                self._send_error(client_conn.socket, "AUTH_FAIL", "User already exists")
                return False
                
        except Exception as e:
            print(f"[{session_id[:8]}] Registration error: {e}")
            self._send_error(client_conn.socket, "AUTH_FAIL", f"Registration failed: {str(e)}")
            return False
    
    def _handle_login(self, client_conn: ClientConnection, credentials: Dict[str, Any]) -> bool:
        """
        Handle user login.
        
        Args:
            client_conn: Client connection object
            credentials: Decrypted login credentials
            
        Returns:
            True if login successful
        """
        session_id = client_conn.session.session_id
        
        try:
            email = credentials.get('email')
            password = credentials.get('password')
            
            print(f"[{session_id[:8]}] Processing login for {email}")
            
            # Authenticate user against database
            auth_result = authenticate_user_detailed(email, password)
            
            if auth_result.success:
                print(f"[{session_id[:8]}] Login successful for {email}")
                client_conn.session.is_authenticated = True
                client_conn.authenticated_user = email
                
                # Add to authenticated clients
                with self.clients_lock:
                    self.authenticated_clients[email] = session_id
                
                # Send success response
                response = {"success": True, "message": "Login successful"}
                return self._send_message(client_conn.socket, response)
            else:
                print(f"[{session_id[:8]}] Login failed for {email}: {auth_result.error}")
                self._send_error(client_conn.socket, "AUTH_FAIL", auth_result.error)
                return False
                
        except Exception as e:
            print(f"[{session_id[:8]}] Login error: {e}")
            self._send_error(client_conn.socket, "AUTH_FAIL", f"Login failed: {str(e)}")
            return False
    
    def _perform_key_exchange(self, client_conn: ClientConnection) -> bool:
        """
        Perform Diffie-Hellman key exchange for session key establishment.
        
        Args:
            client_conn: Client connection object
            
        Returns:
            True if key exchange successful
        """
        session_id = client_conn.session.session_id
        
        try:
            print(f"[{session_id[:8]}] Starting key exchange...")
            
            # Receive DH client message
            dh_client_data = self._receive_message(client_conn.socket)
            if not dh_client_data:
                print(f"[{session_id[:8]}] Failed to receive DH client message")
                return False
            
            if dh_client_data.get('type') != 'dh_client':
                print(f"[{session_id[:8]}] Expected dh_client message, got {dh_client_data.get('type')}")
                return False
            
            try:
                dh_client_msg = DHClientMessage(**dh_client_data)
            except Exception as e:
                print(f"[{session_id[:8]}] Invalid DH client message: {e}")
                self._send_error(client_conn.socket, "AUTH_FAIL", "Invalid DH message format")
                return False
            
            # Create DH exchange with client's parameters
            dh_exchange = DHKeyExchange(dh_client_msg.p, dh_client_msg.g)
            
            # Generate our keypair
            our_public = dh_exchange.generate_keypair()
            
            # Compute session key
            session_key = dh_exchange.compute_session_key(dh_client_msg.A)
            
            # Store session key
            client_conn.session.session_key = session_key
            client_conn.session.is_key_established = True
            
            # Send DH server response
            dh_server_msg = DHServerMessage(
                type="dh_server",
                B=our_public
            )
            
            if not self._send_message(client_conn.socket, dh_server_msg):
                print(f"[{session_id[:8]}] Failed to send DH server message")
                return False
            
            print(f"[{session_id[:8]}] Session key established successfully")
            
            # Initialize message handler and transcript manager
            client_conn.message_handler = SecureMessageHandler(server_sequence_manager)
            
            # Create sequence state for this session
            server_sequence_manager.create_session(session_id)
            
            # Initialize transcript manager
            transcript_filename = f"server_transcript_{session_id}.txt"
            client_conn.transcript_manager = TranscriptManager(transcript_filename, client_conn.session.peer_certificate)
            client_conn.session.transcript_file = transcript_filename
            
            return True
            
        except Exception as e:
            print(f"[{session_id[:8]}] Key exchange error: {e}")
            return False
    
    def _handle_message_loop(self, client_conn: ClientConnection):
        """
        Handle the main message processing loop for a client.
        
        Args:
            client_conn: Client connection object
        """
        session_id = client_conn.session.session_id
        
        try:
            print(f"[{session_id[:8]}] Starting message loop")
            
            # Extract peer public key from certificate
            peer_public_key = extract_public_key(client_conn.session.peer_certificate)
            
            while self.running:
                # Receive message from client
                message_data = self._receive_message(client_conn.socket)
                if not message_data:
                    print(f"[{session_id[:8]}] Client disconnected")
                    break
                
                # Handle different message types
                msg_type = message_data.get('type')
                
                if msg_type == 'msg':
                    self._handle_chat_message(client_conn, message_data, peer_public_key)
                elif msg_type == 'receipt':
                    self._handle_session_receipt(client_conn, message_data)
                else:
                    print(f"[{session_id[:8]}] Unknown message type: {msg_type}")
                    
        except Exception as e:
            print(f"[{session_id[:8]}] Message loop error: {e}")
    
    def _handle_chat_message(self, client_conn: ClientConnection, message_data: Dict[str, Any], peer_public_key: rsa.RSAPublicKey):
        """
        Handle incoming chat message from client.
        
        Args:
            client_conn: Client connection object
            message_data: Raw message data
            peer_public_key: Client's RSA public key
        """
        session_id = client_conn.session.session_id
        
        try:
            # Parse chat message
            chat_message = ChatMessage(**message_data)
            
            # Verify and decrypt message
            success, result, error_code = client_conn.message_handler.receive_message(
                chat_message, client_conn.session, peer_public_key
            )
            
            if success:
                print(f"[{session_id[:8]}] Received message: {result}")
                
                # Log to transcript
                client_conn.transcript_manager.append_message(chat_message)
                
                # Route message to other authenticated clients
                self._route_message_to_clients(client_conn, result)
                
            else:
                print(f"[{session_id[:8]}] Message verification failed: {result}")
                self._send_error(client_conn.socket, error_code, result)
                
        except Exception as e:
            print(f"[{session_id[:8]}] Chat message handling error: {e}")
            self._send_error(client_conn.socket, "DECRYPT_FAIL", str(e))
    
    def _route_message_to_clients(self, sender_conn: ClientConnection, message_text: str):
        """
        Route message from sender to all other authenticated clients.
        
        Args:
            sender_conn: Connection object of message sender
            message_text: Decrypted message text to route
        """
        sender_session_id = sender_conn.session.session_id
        sender_email = sender_conn.authenticated_user
        
        # Format message with sender information
        formatted_message = f"[{sender_email}] {message_text}"
        
        # Send to all other authenticated clients
        with self.clients_lock:
            for session_id, client_conn in self.clients.items():
                # Skip sender and unauthenticated clients
                if (session_id == sender_session_id or 
                    not client_conn.session.is_authenticated or
                    not client_conn.session.is_key_established):
                    continue
                
                try:
                    # Encrypt and send message to this client
                    chat_message = client_conn.message_handler.send_message(
                        formatted_message, client_conn.session, self.server_private_key
                    )
                    
                    # Log to recipient's transcript
                    client_conn.transcript_manager.append_message(chat_message)
                    
                    # Send to client
                    self._send_message(client_conn.socket, chat_message)
                    
                    print(f"[{session_id[:8]}] Routed message from {sender_email}")
                    
                except Exception as e:
                    print(f"[{session_id[:8]}] Failed to route message: {e}")
    
    def _handle_session_receipt(self, client_conn: ClientConnection, message_data: Dict[str, Any]):
        """
        Handle session receipt from client.
        
        Args:
            client_conn: Client connection object
            message_data: Raw receipt message data
        """
        session_id = client_conn.session.session_id
        
        try:
            receipt = SessionReceipt(**message_data)
            print(f"[{session_id[:8]}] Received session receipt")
            print(f"  Transcript hash: {receipt.transcript_sha256}")
            print(f"  Messages: {receipt.first_seq} - {receipt.last_seq}")
            
            # Generate our own session receipt
            our_receipt = client_conn.transcript_manager.generate_session_receipt(
                self.server_private_key
            )
            
            # Send our receipt to client
            if self._send_message(client_conn.socket, our_receipt):
                print(f"[{session_id[:8]}] Sent session receipt to client")
            else:
                print(f"[{session_id[:8]}] Failed to send session receipt")
                
        except Exception as e:
            print(f"[{session_id[:8]}] Session receipt handling error: {e}")
    
    def _send_message(self, client_socket: socket.socket, message: Any) -> bool:
        """
        Send message to client.
        
        Args:
            client_socket: Client socket
            message: Message object or dictionary
            
        Returns:
            True if sent successfully
        """
        try:
            if hasattr(message, 'model_dump_json'):
                # Pydantic v2 model
                message_json = message.model_dump_json()
            elif hasattr(message, 'json'):
                # Pydantic v1 model (fallback)
                message_json = message.json()
            else:
                # Dictionary
                message_json = json.dumps(message)
            
            message_bytes = message_json.encode('utf-8')
            
            # Send length prefix followed by message
            length = len(message_bytes)
            length_bytes = length.to_bytes(4, byteorder='big')
            
            client_socket.sendall(length_bytes + message_bytes)
            return True
        except Exception as e:
            print(f"Failed to send message: {e}")
            return False
    
    def _receive_message(self, client_socket: socket.socket) -> Optional[Dict[str, Any]]:
        """
        Receive message from client.
        
        Args:
            client_socket: Client socket
            
        Returns:
            Parsed message dictionary or None if error
        """
        try:
            # Read length prefix
            length_bytes = self._recv_exact(client_socket, 4)
            if not length_bytes:
                return None
            
            length = int.from_bytes(length_bytes, byteorder='big')
            
            # Read message data
            message_bytes = self._recv_exact(client_socket, length)
            if not message_bytes:
                return None
            
            message_json = message_bytes.decode('utf-8')
            return json.loads(message_json)
        except Exception as e:
            print(f"Failed to receive message: {e}")
            return None
    
    def _recv_exact(self, client_socket: socket.socket, length: int) -> Optional[bytes]:
        """Receive exact number of bytes."""
        data = b''
        while len(data) < length:
            chunk = client_socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data
    
    def _send_error(self, client_socket: socket.socket, error_code: str, error_message: str):
        """
        Send error message to client.
        
        Args:
            client_socket: Client socket
            error_code: Error code (BAD_CERT, AUTH_FAIL, etc.)
            error_message: Human-readable error message
        """
        try:
            error_msg = ErrorMessage(
                type="error",
                code=error_code,
                message=error_message
            )
            self._send_message(client_socket, error_msg)
        except Exception as e:
            print(f"Failed to send error message: {e}")
    
    def _cleanup_client(self, client_conn: ClientConnection):
        """
        Clean up client connection and resources.
        
        Args:
            client_conn: Client connection object to cleanup
        """
        session_id = client_conn.session.session_id
        
        try:
            print(f"[{session_id[:8]}] Cleaning up client connection")
            
            # Remove from authenticated clients if authenticated
            if client_conn.authenticated_user:
                with self.clients_lock:
                    if client_conn.authenticated_user in self.authenticated_clients:
                        del self.authenticated_clients[client_conn.authenticated_user]
            
            # Remove from clients list
            with self.clients_lock:
                if session_id in self.clients:
                    del self.clients[session_id]
            
            # Close socket
            try:
                client_conn.socket.close()
            except:
                pass
            
            # Cleanup session resources
            if client_conn.session:
                client_conn.session.clear_sensitive_data()
            
            # Cleanup control plane
            if client_conn.control_plane:
                client_conn.control_plane.cleanup()
            
            print(f"[{session_id[:8]}] Client cleanup completed")
            
        except Exception as e:
            print(f"[{session_id[:8]}] Error during client cleanup: {e}")


def main():
    """Main server application entry point."""
    print("=== SecureChat Server ===")
    
    # Parse command line arguments
    host = "localhost"
    port = 8443
    
    if len(sys.argv) > 1:
        host = sys.argv[1]
    if len(sys.argv) > 2:
        try:
            port = int(sys.argv[2])
        except ValueError:
            print("Invalid port number")
            sys.exit(1)
    
    # Create server instance
    server = SecureChatServer(host, port)
    
    try:
        # Start server
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    except Exception as e:
        print(f"Server error: {e}")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()