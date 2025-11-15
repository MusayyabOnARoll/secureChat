"""
SecureChat Client Application
Console-based client with PKI authentication and encrypted messaging.
"""

import socket
import json
import sys
import os
import threading
import time
from typing import Optional, Dict, Any

from app.common.protocol import (
    HelloMessage, ServerHelloMessage, DHClientMessage, DHServerMessage,
    ChatMessage, SessionReceipt, ErrorMessage
)
from app.common.utils import (
    serialize_message, deserialize_message, generate_nonce, now_ms, b64e, b64d
)
from app.common.session import SessionState, generate_session_id
from app.common.control_plane import ControlPlaneProtocol
from app.crypto.pki import validate_certificate, extract_public_key, get_certificate_fingerprint
from app.crypto.dh import DHKeyExchange, get_default_parameters
from app.common.message_crypto import SecureMessageHandler
from app.common.sequence import client_sequence_manager
from app.storage.transcript import TranscriptManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


class SecureChatClient:
    """
    SecureChat client implementation with PKI authentication and encrypted messaging.
    """
    
    def __init__(self, server_host: str = "localhost", server_port: int = 8443):
        """
        Initialize SecureChat client.
        
        Args:
            server_host: Server hostname or IP address
            server_port: Server port number
        """
        self.server_host = server_host
        self.server_port = server_port
        self.socket: Optional[socket.socket] = None
        self.session: Optional[SessionState] = None
        self.control_plane: Optional[ControlPlaneProtocol] = None
        self.message_handler: Optional[SecureMessageHandler] = None
        self.transcript_manager: Optional[TranscriptManager] = None
        
        # Certificate paths
        self.client_cert_path = "client1_client_cert.pem"
        self.client_key_path = "client1_client_key.pem"
        self.ca_cert_path = "ca_cert.pem"
        
        # Load certificates
        self.client_cert_pem = self._load_certificate(self.client_cert_path)
        self.ca_cert_pem = self._load_certificate(self.ca_cert_path)
        
        # Message handling
        self.running = False
        self.receive_thread: Optional[threading.Thread] = None
    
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
    
    def connect(self) -> bool:
        """
        Establish TCP connection to server.
        
        Returns:
            True if connection successful
        """
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(30.0)  # 30 second timeout
            self.socket.connect((self.server_host, self.server_port))
            print(f"Connected to server at {self.server_host}:{self.server_port}")
            return True
        except Exception as e:
            print(f"Failed to connect to server: {e}")
            return False
    
    def disconnect(self):
        """Close connection and cleanup resources."""
        self.running = False
        
        if self.receive_thread and self.receive_thread.is_alive():
            self.receive_thread.join(timeout=2.0)
        
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
            self.socket = None
        
        if self.session:
            self.session.clear_sensitive_data()
        
        if self.control_plane:
            self.control_plane.cleanup()
    
    def send_message(self, message: Any) -> bool:
        """
        Send message to server.
        
        Args:
            message: Pydantic message object
            
        Returns:
            True if sent successfully
        """
        try:
            message_json = serialize_message(message)
            message_bytes = message_json.encode('utf-8')
            
            # Send length prefix followed by message
            length = len(message_bytes)
            length_bytes = length.to_bytes(4, byteorder='big')
            
            self.socket.sendall(length_bytes + message_bytes)
            return True
        except Exception as e:
            print(f"Failed to send message: {e}")
            return False
    
    def receive_message(self) -> Optional[Dict[str, Any]]:
        """
        Receive message from server.
        
        Returns:
            Parsed message dictionary or None if error
        """
        try:
            # Read length prefix
            length_bytes = self._recv_exact(4)
            if not length_bytes:
                return None
            
            length = int.from_bytes(length_bytes, byteorder='big')
            
            # Read message data
            message_bytes = self._recv_exact(length)
            if not message_bytes:
                return None
            
            message_json = message_bytes.decode('utf-8')
            return json.loads(message_json)
        except Exception as e:
            print(f"Failed to receive message: {e}")
            return None
    
    def _recv_exact(self, length: int) -> Optional[bytes]:
        """Receive exact number of bytes."""
        data = b''
        while len(data) < length:
            chunk = self.socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data
    
    def perform_certificate_exchange(self) -> bool:
        """
        Perform mutual certificate exchange and validation.
        
        Returns:
            True if certificate exchange successful
        """
        try:
            print("Starting certificate exchange...")
            
            # Send client hello with certificate
            client_hello = HelloMessage(
                type="hello",
                cert=self.client_cert_pem,
                nonce=generate_nonce()
            )
            
            if not self.send_message(client_hello):
                print("Failed to send client hello")
                return False
            
            # Receive server hello
            response = self.receive_message()
            if not response:
                print("Failed to receive server hello")
                return False
            
            if response.get('type') == 'error':
                error_msg = ErrorMessage(**response)
                print(f"Server error: {error_msg.code} - {error_msg.message}")
                return False
            
            if response.get('type') != 'server_hello':
                print(f"Unexpected response type: {response.get('type')}")
                return False
            
            server_hello = ServerHelloMessage(**response)
            
            # Validate server certificate
            try:
                is_valid, server_cn = validate_certificate(
                    server_hello.cert, 
                    self.ca_cert_pem,
                    expected_cn="localhost"  # Expected server CN
                )
                print(f"Server certificate validated successfully (CN: {server_cn})")
                
                # Store server certificate in session
                if not self.session:
                    self.session = SessionState(session_id=generate_session_id())
                
                self.session.set_peer_certificate(server_hello.cert)
                print(f"Server certificate fingerprint: {self.session.peer_cert_fingerprint}")
                
                return True
                
            except Exception as e:
                print(f"Server certificate validation failed: {e}")
                return False
                
        except Exception as e:
            print(f"Certificate exchange failed: {e}")
            return False
    
    def perform_authentication(self) -> bool:
        """
        Perform user authentication (registration or login).
        
        Returns:
            True if authentication successful
        """
        try:
            print("\n=== User Authentication ===")
            
            # Initialize Control Plane
            self.control_plane = ControlPlaneProtocol()
            
            # Perform temporary DH exchange for credential encryption
            print("Establishing secure channel for credentials...")
            
            temp_dh_init = self.control_plane.create_temp_dh_init()
            if not self.send_message(temp_dh_init):
                print("Failed to send temporary DH init")
                return False
            
            # Receive DH response
            response = self.receive_message()
            if not response:
                print("Failed to receive DH response")
                return False
            
            if response.get('type') == 'error':
                error_msg = ErrorMessage(**response)
                print(f"Server error: {error_msg.code} - {error_msg.message}")
                return False
            
            # Complete DH exchange
            temp_key = self.control_plane.handle_temp_dh_response(response)
            print("Temporary key established for credential encryption")
            
            # Get user choice: register or login
            while True:
                choice = input("\nChoose action:\n1. Register new account\n2. Login existing account\nEnter choice (1 or 2): ").strip()
                
                if choice == '1':
                    return self._perform_registration()
                elif choice == '2':
                    return self._perform_login()
                else:
                    print("Invalid choice. Please enter 1 or 2.")
        
        except Exception as e:
            print(f"Authentication failed: {e}")
            return False
    
    def _perform_registration(self) -> bool:
        """Perform user registration."""
        try:
            print("\n--- User Registration ---")
            
            # Get registration details
            email = input("Enter email: ").strip()
            username = input("Enter username: ").strip()
            password = input("Enter password: ").strip()
            
            # Validate inputs
            if not email or '@' not in email:
                print("Invalid email address")
                return False
            
            if not username or len(username) < 3:
                print("Username must be at least 3 characters")
                return False
            
            if not password or len(password) < 6:
                print("Password must be at least 6 characters")
                return False
            
            # Create encrypted registration message
            encrypted_reg = self.control_plane.create_encrypted_register(email, username, password)
            
            if not self.send_message(encrypted_reg):
                print("Failed to send registration request")
                return False
            
            # Receive response
            response = self.receive_message()
            if not response:
                print("Failed to receive registration response")
                return False
            
            if response.get('type') == 'error':
                error_msg = ErrorMessage(**response)
                print(f"Registration failed: {error_msg.code} - {error_msg.message}")
                return False
            
            if response.get('success'):
                print("Registration successful!")
                self.session.is_authenticated = True
                return True
            else:
                print("Registration failed")
                return False
                
        except Exception as e:
            print(f"Registration error: {e}")
            return False
    
    def _perform_login(self) -> bool:
        """Perform user login."""
        try:
            print("\n--- User Login ---")
            
            # Get login credentials
            email = input("Enter email: ").strip()
            password = input("Enter password: ").strip()
            
            if not email or not password:
                print("Email and password are required")
                return False
            
            # Create encrypted login message
            encrypted_login = self.control_plane.create_encrypted_login(email, password)
            
            if not self.send_message(encrypted_login):
                print("Failed to send login request")
                return False
            
            # Receive response
            response = self.receive_message()
            if not response:
                print("Failed to receive login response")
                return False
            
            if response.get('type') == 'error':
                error_msg = ErrorMessage(**response)
                print(f"Login failed: {error_msg.code} - {error_msg.message}")
                return False
            
            if response.get('success'):
                print("Login successful!")
                self.session.is_authenticated = True
                return True
            else:
                print("Login failed - invalid credentials")
                return False
                
        except Exception as e:
            print(f"Login error: {e}")
            return False
    
    def perform_key_exchange(self) -> bool:
        """
        Perform Diffie-Hellman key exchange for session key establishment.
        
        Returns:
            True if key exchange successful
        """
        try:
            print("\n=== Key Exchange ===")
            print("Establishing session key...")
            
            # Get default DH parameters
            p, g = get_default_parameters()
            
            # Create DH exchange instance
            dh_exchange = DHKeyExchange(p, g)
            
            # Generate our keypair
            our_public = dh_exchange.generate_keypair()
            
            # Send DH client message
            dh_client_msg = DHClientMessage(
                type="dh_client",
                g=g,
                p=p,
                A=our_public
            )
            
            if not self.send_message(dh_client_msg):
                print("Failed to send DH client message")
                return False
            
            # Receive DH server response
            response = self.receive_message()
            if not response:
                print("Failed to receive DH server response")
                return False
            
            if response.get('type') == 'error':
                error_msg = ErrorMessage(**response)
                print(f"Server error: {error_msg.code} - {error_msg.message}")
                return False
            
            if response.get('type') != 'dh_server':
                print(f"Unexpected response type: {response.get('type')}")
                return False
            
            dh_server_msg = DHServerMessage(**response)
            
            # Compute session key
            session_key = dh_exchange.compute_session_key(dh_server_msg.B)
            
            # Store session key
            self.session.session_key = session_key
            self.session.is_key_established = True
            
            print("Session key established successfully!")
            
            # Initialize message handler and transcript manager
            self.message_handler = SecureMessageHandler(client_sequence_manager)
            
            # Create sequence state for this session
            client_sequence_manager.create_session(self.session.session_id)
            
            # Initialize transcript manager
            transcript_filename = f"client_transcript_{self.session.session_id}.txt"
            self.transcript_manager = TranscriptManager(transcript_filename, self.session.peer_certificate)
            self.session.transcript_file = transcript_filename
            
            return True
            
        except Exception as e:
            print(f"Key exchange failed: {e}")
            return False
    
    def load_private_key(self) -> rsa.RSAPrivateKey:
        """Load client private key from file."""
        try:
            with open(self.client_key_path, 'rb') as f:
                private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None
                )
            return private_key
        except Exception as e:
            print(f"Failed to load private key: {e}")
            sys.exit(1)
    
    def start_message_loop(self):
        """Start the main message handling loop."""
        try:
            print("\n=== Secure Chat Session ===")
            print("Type messages to send. Type '/quit' to exit.")
            print("=" * 50)
            
            # Load private key for signing
            private_key = self.load_private_key()
            
            # Extract peer public key from certificate
            peer_public_key = extract_public_key(self.session.peer_certificate)
            
            # Start receive thread
            self.running = True
            self.receive_thread = threading.Thread(
                target=self._receive_message_loop,
                args=(peer_public_key,),
                daemon=True
            )
            self.receive_thread.start()
            
            # Main input loop
            while self.running:
                try:
                    message = input()
                    
                    if message.strip() == '/quit':
                        print("Exiting chat...")
                        break
                    
                    if message.strip() == '':
                        continue
                    
                    # Encrypt and send message
                    if self._send_chat_message(message, private_key):
                        print(f"[SENT] {message}")
                    else:
                        print("Failed to send message")
                        
                except KeyboardInterrupt:
                    print("\nExiting chat...")
                    break
                except EOFError:
                    print("\nInput closed, exiting...")
                    break
            
            # Generate session receipt
            self._generate_session_receipt(private_key)
            
        except Exception as e:
            print(f"Message loop error: {e}")
        finally:
            self.running = False
    
    def _send_chat_message(self, plaintext: str, private_key: rsa.RSAPrivateKey) -> bool:
        """
        Encrypt and send a chat message.
        
        Args:
            plaintext: Message content to send
            private_key: RSA private key for signing
            
        Returns:
            True if message sent successfully
        """
        try:
            # Encrypt and sign message
            chat_message = self.message_handler.send_message(
                plaintext, self.session, private_key
            )
            
            # Log to transcript
            self.transcript_manager.append_message_fields(
                chat_message.seqno,
                chat_message.ts,
                chat_message.ct,
                chat_message.sig
            )
            
            # Send to server
            return self.send_message(chat_message)
            
        except Exception as e:
            print(f"Failed to send chat message: {e}")
            return False
    
    def _receive_message_loop(self, peer_public_key: rsa.RSAPublicKey):
        """
        Background thread for receiving and processing messages.
        
        Args:
            peer_public_key: Peer's RSA public key for verification
        """
        while self.running:
            try:
                # Receive message from server
                response = self.receive_message()
                if not response:
                    if self.running:  # Only print error if we're still running
                        print("\n[ERROR] Lost connection to server")
                    break
                
                # Handle different message types
                msg_type = response.get('type')
                
                if msg_type == 'msg':
                    # Handle chat message
                    try:
                        chat_message = ChatMessage(**response)
                        success, result, error_code = self.message_handler.receive_message(
                            chat_message, self.session, peer_public_key
                        )
                        
                        if success:
                            print(f"\n[RECEIVED] {result}")
                            
                            # Log to transcript
                            self.transcript_manager.append_message_fields(
                                chat_message.seqno,
                                chat_message.ts,
                                chat_message.ct,
                                chat_message.sig
                            )
                        else:
                            print(f"\n[ERROR] Message verification failed: {result}")
                            
                    except Exception as e:
                        print(f"\n[ERROR] Failed to process chat message: {e}")
                
                elif msg_type == 'receipt':
                    # Handle session receipt
                    try:
                        receipt = SessionReceipt(**response)
                        print(f"\n[RECEIPT] Received session receipt from peer")
                        print(f"  Transcript hash: {receipt.transcript_sha256}")
                        print(f"  Messages: {receipt.first_seq} - {receipt.last_seq}")
                    except Exception as e:
                        print(f"\n[ERROR] Failed to process receipt: {e}")
                
                elif msg_type == 'error':
                    # Handle error message
                    try:
                        error_msg = ErrorMessage(**response)
                        print(f"\n[ERROR] Server error: {error_msg.code} - {error_msg.message}")
                    except Exception as e:
                        print(f"\n[ERROR] Failed to process error message: {e}")
                
                else:
                    print(f"\n[WARNING] Unknown message type: {msg_type}")
                    
            except Exception as e:
                if self.running:
                    print(f"\n[ERROR] Receive loop error: {e}")
                break
    
    def _generate_session_receipt(self, private_key: rsa.RSAPrivateKey):
        """
        Generate and send session receipt for non-repudiation.
        
        Args:
            private_key: RSA private key for signing receipt
        """
        try:
            print("\nGenerating session receipt...")
            
            # Generate receipt
            receipt = self.transcript_manager.generate_session_receipt(private_key)
            
            # Send receipt to server
            if self.send_message(receipt):
                print("Session receipt sent successfully")
            else:
                print("Failed to send session receipt")
                
        except Exception as e:
            print(f"Failed to generate session receipt: {e}")


def main():
    """Main client application entry point."""
    print("=== SecureChat Client ===")
    
    # Parse command line arguments
    server_host = "localhost"
    server_port = 8443
    
    if len(sys.argv) > 1:
        server_host = sys.argv[1]
    if len(sys.argv) > 2:
        try:
            server_port = int(sys.argv[2])
        except ValueError:
            print("Invalid port number")
            sys.exit(1)
    
    # Create client instance
    client = SecureChatClient(server_host, server_port)
    
    try:
        # Connect to server
        if not client.connect():
            print("Failed to connect to server")
            sys.exit(1)
        
        # Perform certificate exchange
        if not client.perform_certificate_exchange():
            print("Certificate exchange failed")
            sys.exit(1)
        
        # Perform authentication
        if not client.perform_authentication():
            print("Authentication failed")
            sys.exit(1)
        
        # Perform key exchange
        if not client.perform_key_exchange():
            print("Key exchange failed")
            sys.exit(1)
        
        print("\nConnection, authentication, and key exchange successful!")
        
        # Start message handling loop
        client.start_message_loop()
        
    except KeyboardInterrupt:
        print("\nShutting down client...")
    except Exception as e:
        print(f"Client error: {e}")
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
