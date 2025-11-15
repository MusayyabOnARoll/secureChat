"""
Control Plane implementation for SecureChat system.
Handles temporary key exchange and secure credential transmission.
"""

import json
import base64
import secrets
from typing import Tuple, Dict, Any, Optional
from pydantic import BaseModel, Field

from app.crypto.dh import DHKeyExchange, get_default_parameters
from app.crypto.aes import encrypt, decrypt
from app.common.protocol import RegisterMessage, LoginMessage


class TempDHMessage(BaseModel):
    """Temporary DH exchange message for Control Plane."""
    type: str = Field(..., description="Message type")
    g: int = Field(..., description="DH generator")
    p: int = Field(..., description="DH prime modulus")
    public_key: int = Field(..., description="DH public key")
    nonce: str = Field(..., description="Base64-encoded nonce")


class EncryptedCredentialsMessage(BaseModel):
    """Encrypted credentials message."""
    type: str = Field(..., description="Message type (register_encrypted/login_encrypted)")
    nonce: str = Field(..., description="Base64-encoded nonce for replay protection")
    ciphertext: str = Field(..., description="Base64-encoded encrypted credentials")


class ControlPlaneManager:
    """
    Manages Control Plane operations for secure credential transmission.
    
    Implements temporary DH key exchange specifically for encrypting
    user credentials during registration and login.
    """
    
    def __init__(self):
        """Initialize Control Plane manager."""
        self.temp_dh = None
        self.temp_key = None
        self.peer_nonce = None
        self.own_nonce = None
    
    def initiate_temp_exchange(self) -> TempDHMessage:
        """
        Initiate temporary DH exchange (client side).
        
        Returns:
            TempDHMessage with our DH parameters and public key
        """
        # Get default DH parameters
        p, g = get_default_parameters()
        
        # Create DH exchange instance
        self.temp_dh = DHKeyExchange(p, g)
        
        # Generate our keypair
        our_public = self.temp_dh.generate_keypair()
        
        # Generate nonce for replay protection
        self.own_nonce = base64.b64encode(secrets.token_bytes(16)).decode('ascii')
        
        return TempDHMessage(
            type="temp_dh_init",
            g=g,
            p=p,
            public_key=our_public,
            nonce=self.own_nonce
        )
    
    def respond_temp_exchange(self, init_msg: TempDHMessage) -> Tuple[TempDHMessage, bytes]:
        """
        Respond to temporary DH exchange (server side).
        
        Args:
            init_msg: Initial DH message from client
            
        Returns:
            Tuple of (response message, derived temporary key)
        """
        # Store peer nonce
        self.peer_nonce = init_msg.nonce
        
        # Create DH exchange with peer's parameters
        self.temp_dh = DHKeyExchange(init_msg.p, init_msg.g)
        
        # Generate our keypair
        our_public = self.temp_dh.generate_keypair()
        
        # Compute shared secret and derive key
        self.temp_key = self.temp_dh.compute_session_key(init_msg.public_key)
        
        # Generate our nonce
        self.own_nonce = base64.b64encode(secrets.token_bytes(16)).decode('ascii')
        
        response = TempDHMessage(
            type="temp_dh_response",
            g=init_msg.g,
            p=init_msg.p,
            public_key=our_public,
            nonce=self.own_nonce
        )
        
        return response, self.temp_key
    
    def complete_temp_exchange(self, response_msg: TempDHMessage) -> bytes:
        """
        Complete temporary DH exchange (client side).
        
        Args:
            response_msg: Response message from server
            
        Returns:
            Derived temporary key
        """
        if not self.temp_dh:
            raise ValueError("Must initiate exchange first")
        
        # Store peer nonce
        self.peer_nonce = response_msg.nonce
        
        # Compute shared secret and derive key
        self.temp_key = self.temp_dh.compute_session_key(response_msg.public_key)
        
        return self.temp_key
    
    def encrypt_credentials(self, credentials: Dict[str, Any]) -> EncryptedCredentialsMessage:
        """
        Encrypt user credentials using temporary key.
        
        Args:
            credentials: Dictionary containing credential data
            
        Returns:
            EncryptedCredentialsMessage with encrypted credentials
        """
        if not self.temp_key:
            raise ValueError("Temporary key not established")
        
        # Serialize credentials to JSON
        credentials_json = json.dumps(credentials, sort_keys=True)
        credentials_bytes = credentials_json.encode('utf-8')
        
        # Encrypt with temporary AES key
        ciphertext = encrypt(credentials_bytes, self.temp_key)
        
        # Generate fresh nonce for this message
        message_nonce = base64.b64encode(secrets.token_bytes(16)).decode('ascii')
        
        # Determine message type based on credentials
        msg_type = "register_encrypted" if "username" in credentials else "login_encrypted"
        
        return EncryptedCredentialsMessage(
            type=msg_type,
            nonce=message_nonce,
            ciphertext=base64.b64encode(ciphertext).decode('ascii')
        )
    
    def decrypt_credentials(self, encrypted_msg: EncryptedCredentialsMessage) -> Dict[str, Any]:
        """
        Decrypt user credentials using temporary key.
        
        Args:
            encrypted_msg: Encrypted credentials message
            
        Returns:
            Dictionary containing decrypted credential data
        """
        if not self.temp_key:
            raise ValueError("Temporary key not established")
        
        # Decode ciphertext
        ciphertext = base64.b64decode(encrypted_msg.ciphertext)
        
        # Decrypt with temporary AES key
        plaintext_bytes = decrypt(ciphertext, self.temp_key)
        
        # Parse JSON credentials
        credentials_json = plaintext_bytes.decode('utf-8')
        credentials = json.loads(credentials_json)
        
        return credentials
    
    def encrypt_register_message(self, email: str, username: str, password: str) -> EncryptedCredentialsMessage:
        """
        Encrypt registration credentials.
        
        Args:
            email: User email
            username: Username
            password: Password
            
        Returns:
            Encrypted registration message
        """
        # Create registration data
        reg_data = {
            "type": "register",
            "email": email,
            "username": username,
            "password": password
        }
        
        return self.encrypt_credentials(reg_data)
    
    def encrypt_login_message(self, email: str, password: str) -> EncryptedCredentialsMessage:
        """
        Encrypt login credentials.
        
        Args:
            email: User email
            password: Password
            
        Returns:
            Encrypted login message
        """
        # Create login data
        login_data = {
            "type": "login",
            "email": email,
            "password": password
        }
        
        return self.encrypt_credentials(login_data)
    
    def decrypt_register_message(self, encrypted_msg: EncryptedCredentialsMessage) -> RegisterMessage:
        """
        Decrypt and validate registration message.
        
        Args:
            encrypted_msg: Encrypted registration message
            
        Returns:
            RegisterMessage object
        """
        credentials = self.decrypt_credentials(encrypted_msg)
        
        # Validate and create RegisterMessage
        return RegisterMessage(
            type="register",
            email=credentials["email"],
            username=credentials["username"],
            password=credentials["password"]
        )
    
    def decrypt_login_message(self, encrypted_msg: EncryptedCredentialsMessage) -> LoginMessage:
        """
        Decrypt and validate login message.
        
        Args:
            encrypted_msg: Encrypted login message
            
        Returns:
            LoginMessage object
        """
        credentials = self.decrypt_credentials(encrypted_msg)
        
        # Validate and create LoginMessage
        return LoginMessage(
            type="login",
            email=credentials["email"],
            password=credentials["password"]
        )
    
    def cleanup(self):
        """Clear sensitive temporary data."""
        if self.temp_key:
            # Overwrite key with zeros
            self.temp_key = b'\x00' * len(self.temp_key)
            self.temp_key = None
        
        self.temp_dh = None
        self.peer_nonce = None
        self.own_nonce = None
    
    def validate_nonce_freshness(self, nonce: str, used_nonces: set) -> bool:
        """
        Validate that nonce hasn't been used before.
        
        Args:
            nonce: Nonce to validate
            used_nonces: Set of previously used nonces
            
        Returns:
            True if nonce is fresh
        """
        if nonce in used_nonces:
            return False
        
        used_nonces.add(nonce)
        return True


class ControlPlaneProtocol:
    """
    Protocol handler for Control Plane operations.
    
    Manages the complete Control Plane flow including certificate exchange,
    temporary key establishment, and secure credential transmission.
    """
    
    def __init__(self):
        """Initialize Control Plane protocol handler."""
        self.control_manager = ControlPlaneManager()
        self.used_nonces = set()
        self.is_authenticated = False
    
    def create_temp_dh_init(self) -> TempDHMessage:
        """
        Create initial temporary DH message.
        
        Returns:
            TempDHMessage instance
        """
        return self.control_manager.initiate_temp_exchange()
    
    def handle_temp_dh_init(self, msg_data: Dict[str, Any]) -> Tuple[TempDHMessage, bytes]:
        """
        Handle incoming temporary DH initialization.
        
        Args:
            msg_data: Dictionary representation of TempDHMessage
            
        Returns:
            Tuple of (response message, temporary key)
        """
        init_msg = TempDHMessage(**msg_data)
        
        # Validate nonce freshness
        if not self.control_manager.validate_nonce_freshness(init_msg.nonce, self.used_nonces):
            raise ValueError("Nonce replay detected")
        
        response_msg, temp_key = self.control_manager.respond_temp_exchange(init_msg)
        return response_msg, temp_key
    
    def handle_temp_dh_response(self, msg_data: Dict[str, Any]) -> bytes:
        """
        Handle temporary DH response.
        
        Args:
            msg_data: Dictionary representation of TempDHMessage
            
        Returns:
            Derived temporary key
        """
        response_msg = TempDHMessage(**msg_data)
        
        # Validate nonce freshness
        if not self.control_manager.validate_nonce_freshness(response_msg.nonce, self.used_nonces):
            raise ValueError("Nonce replay detected")
        
        return self.control_manager.complete_temp_exchange(response_msg)
    
    def create_encrypted_register(self, email: str, username: str, password: str) -> EncryptedCredentialsMessage:
        """
        Create encrypted registration message.
        
        Args:
            email: User email
            username: Username  
            password: Password
            
        Returns:
            EncryptedCredentialsMessage instance
        """
        return self.control_manager.encrypt_register_message(email, username, password)
    
    def create_encrypted_login(self, email: str, password: str) -> EncryptedCredentialsMessage:
        """
        Create encrypted login message.
        
        Args:
            email: User email
            password: Password
            
        Returns:
            EncryptedCredentialsMessage instance
        """
        return self.control_manager.encrypt_login_message(email, password)
    
    def handle_encrypted_credentials(self, msg_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Handle encrypted credentials message.
        
        Args:
            msg_data: Dictionary representation of encrypted message
            
        Returns:
            Decrypted credentials dictionary
        """
        encrypted_msg = EncryptedCredentialsMessage(**msg_data)
        
        # Validate nonce freshness
        if not self.control_manager.validate_nonce_freshness(encrypted_msg.nonce, self.used_nonces):
            raise ValueError("Nonce replay detected")
        
        if encrypted_msg.type == "register_encrypted":
            register_msg = self.control_manager.decrypt_register_message(encrypted_msg)
            return register_msg.model_dump() if hasattr(register_msg, 'model_dump') else register_msg.dict()
        elif encrypted_msg.type == "login_encrypted":
            login_msg = self.control_manager.decrypt_login_message(encrypted_msg)
            return login_msg.model_dump() if hasattr(login_msg, 'model_dump') else login_msg.dict()
        else:
            raise ValueError(f"Unknown encrypted message type: {encrypted_msg.type}")
    
    def cleanup(self):
        """Cleanup Control Plane resources."""
        self.control_manager.cleanup()
        self.used_nonces.clear()
        self.is_authenticated = False