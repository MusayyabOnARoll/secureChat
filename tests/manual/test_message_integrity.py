"""
Integration tests for secure message exchange pipeline.

Tests the complete message encryption, verification, and replay protection
functionality as specified in requirements 4.1, 4.2, 4.3, 4.4, 5.4.
"""

import unittest
import time
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.sign import generate_rsa_keypair
from app.crypto.dh import derive_aes_key
from app.common.session import SessionState
from app.common.sequence import SequenceManager
from app.common.message_crypto import SecureMessageHandler, MessageEncryptionPipeline, MessageVerificationPipeline
from app.common.message_verification import MessageVerifier, ReplayProtectionValidator
from app.common.protocol import ChatMessage


class TestMessageEncryptionPipeline(unittest.TestCase):
    """Test message encryption pipeline functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sequence_manager = SequenceManager()
        self.encryption_pipeline = MessageEncryptionPipeline(self.sequence_manager)
        
        # Generate test keys
        self.private_key, self.public_key = generate_rsa_keypair()
        
        # Create test session
        self.session = SessionState(session_id="test_session")
        self.session.session_key = derive_aes_key(12345678901234567890)
        self.session.is_key_established = True
        
        # Create session in sequence manager
        self.sequence_manager.create_session("test_session")
    
    def test_encrypt_message_success(self):
        """Test successful message encryption."""
        plaintext = "Hello, this is a test message!"
        
        chat_message = self.encryption_pipeline.encrypt_message(
            plaintext, self.session, self.private_key
        )
        
        # Verify message structure
        self.assertEqual(chat_message.type, "msg")
        self.assertEqual(chat_message.seqno, 1)
        self.assertIsInstance(chat_message.ts, int)
        self.assertIsInstance(chat_message.ct, str)
        self.assertIsInstance(chat_message.sig, str)
        
        # Verify session state updated
        self.assertEqual(self.session.send_sequence, 1)
        self.assertEqual(self.session.message_count, 1)
    
    def test_encrypt_message_no_session_key(self):
        """Test encryption failure when session key not established."""
        self.session.session_key = None
        
        with self.assertRaises(ValueError) as context:
            self.encryption_pipeline.encrypt_message(
                "test", self.session, self.private_key
            )
        
        self.assertIn("Session key not established", str(context.exception))
    
    def test_encrypt_message_key_not_established(self):
        """Test encryption failure when key agreement not completed."""
        self.session.is_key_established = False
        
        with self.assertRaises(ValueError) as context:
            self.encryption_pipeline.encrypt_message(
                "test", self.session, self.private_key
            )
        
        self.assertIn("Key agreement not completed", str(context.exception))


class TestMessageVerificationPipeline(unittest.TestCase):
    """Test message verification pipeline functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sequence_manager = SequenceManager()
        self.verification_pipeline = MessageVerificationPipeline(self.sequence_manager)
        self.encryption_pipeline = MessageEncryptionPipeline(self.sequence_manager)
        
        # Generate test keys
        self.alice_private, self.alice_public = generate_rsa_keypair()
        self.bob_private, self.bob_public = generate_rsa_keypair()
        
        # Create test sessions
        session_key = derive_aes_key(98765432109876543210)
        
        self.alice_session = SessionState(session_id="alice_session")
        self.alice_session.session_key = session_key
        self.alice_session.is_key_established = True
        
        self.bob_session = SessionState(session_id="bob_session")
        self.bob_session.session_key = session_key
        self.bob_session.is_key_established = True
        
        # Create sessions in sequence manager
        self.sequence_manager.create_session("alice_session")
        self.sequence_manager.create_session("bob_session")
    
    def test_verify_and_decrypt_success(self):
        """Test successful message verification and decryption."""
        # Alice encrypts message
        plaintext = "Secret message from Alice to Bob"
        chat_message = self.encryption_pipeline.encrypt_message(
            plaintext, self.alice_session, self.alice_private
        )
        
        # Bob verifies and decrypts
        success, result, error_code = self.verification_pipeline.verify_and_decrypt_message(
            chat_message, self.bob_session, self.alice_public
        )
        
        self.assertTrue(success)
        self.assertEqual(result, plaintext)
        self.assertIsNone(error_code)
    
    def test_verify_signature_failure(self):
        """Test verification failure with wrong signature."""
        # Alice encrypts message
        plaintext = "Message from Alice"
        chat_message = self.encryption_pipeline.encrypt_message(
            plaintext, self.alice_session, self.alice_private
        )
        
        # Bob tries to verify with wrong public key
        success, result, error_code = self.verification_pipeline.verify_and_decrypt_message(
            chat_message, self.bob_session, self.bob_public  # Wrong key!
        )
        
        self.assertFalse(success)
        self.assertEqual(error_code, "SIG_FAIL")
        self.assertIn("signature verification failed", result.lower())
    
    def test_replay_attack_prevention(self):
        """Test replay attack prevention."""
        # Alice encrypts message
        plaintext = "Original message"
        chat_message = self.encryption_pipeline.encrypt_message(
            plaintext, self.alice_session, self.alice_private
        )
        
        # Bob receives message first time (should succeed)
        success, result, error_code = self.verification_pipeline.verify_and_decrypt_message(
            chat_message, self.bob_session, self.alice_public
        )
        self.assertTrue(success)
        
        # Try to replay same message (should fail)
        success, result, error_code = self.verification_pipeline.verify_and_decrypt_message(
            chat_message, self.bob_session, self.alice_public
        )
        
        self.assertFalse(success)
        self.assertEqual(error_code, "REPLAY")


class TestSecureMessageHandler(unittest.TestCase):
    """Test high-level secure message handler."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sequence_manager = SequenceManager()
        self.message_handler = SecureMessageHandler(self.sequence_manager)
        
        # Generate test keys
        self.alice_private, self.alice_public = generate_rsa_keypair()
        self.bob_private, self.bob_public = generate_rsa_keypair()
        
        # Create test sessions
        session_key = derive_aes_key(11111111111111111111)
        
        self.alice_session = SessionState(session_id="alice_session")
        self.alice_session.session_key = session_key
        self.alice_session.is_key_established = True
        
        self.bob_session = SessionState(session_id="bob_session")
        self.bob_session.session_key = session_key
        self.bob_session.is_key_established = True
        
        # Create sessions in sequence manager
        self.sequence_manager.create_session("alice_session")
        self.sequence_manager.create_session("bob_session")
    
    def test_full_message_exchange(self):
        """Test complete message exchange between Alice and Bob."""
        # Alice sends message to Bob
        alice_message = "Hello Bob, how are you?"
        encrypted_msg = self.message_handler.send_message(
            alice_message, self.alice_session, self.alice_private
        )
        
        # Bob receives and decrypts Alice's message
        success, decrypted_msg, error_code = self.message_handler.receive_message(
            encrypted_msg, self.bob_session, self.alice_public
        )
        
        self.assertTrue(success)
        self.assertEqual(decrypted_msg, alice_message)
        self.assertIsNone(error_code)
        
        # Bob replies to Alice
        bob_message = "Hi Alice, I'm doing great!"
        encrypted_reply = self.message_handler.send_message(
            bob_message, self.bob_session, self.bob_private
        )
        
        # Alice receives Bob's reply
        success, decrypted_reply, error_code = self.message_handler.receive_message(
            encrypted_reply, self.alice_session, self.bob_public
        )
        
        self.assertTrue(success)
        self.assertEqual(decrypted_reply, bob_message)
        self.assertIsNone(error_code)
    
    def test_message_integrity_validation(self):
        """Test message integrity validation."""
        # Create valid message
        plaintext = "Test message for integrity check"
        chat_message = self.message_handler.send_message(
            plaintext, self.alice_session, self.alice_private
        )
        
        # Validate integrity with correct key
        is_valid = self.message_handler.validate_message_integrity(
            chat_message, self.alice_public
        )
        self.assertTrue(is_valid)
        
        # Validate integrity with wrong key
        is_valid = self.message_handler.validate_message_integrity(
            chat_message, self.bob_public
        )
        self.assertFalse(is_valid)


class TestReplayProtection(unittest.TestCase):
    """Test replay protection mechanisms."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.sequence_manager = SequenceManager()
        self.verifier = MessageVerifier(self.sequence_manager)
        self.replay_validator = ReplayProtectionValidator(self.sequence_manager)
        
        # Create test session
        self.sequence_manager.create_session("test_session")
    
    def test_sequence_number_validation(self):
        """Test sequence number validation for replay protection."""
        # Create test messages with different sequence numbers (using valid base64)
        msg1 = ChatMessage(type="msg", seqno=1, ts=int(time.time()), ct="dGVzdDE=", sig="c2lnMQ==")
        msg2 = ChatMessage(type="msg", seqno=2, ts=int(time.time()), ct="dGVzdDI=", sig="c2lnMg==")
        msg3 = ChatMessage(type="msg", seqno=1, ts=int(time.time()), ct="dGVzdDM=", sig="c2lnMw==")  # Replay
        
        # First message should be accepted
        is_valid, error_msg, error_code = self.replay_validator.validate_message_ordering(
            msg1, "test_session"
        )
        self.assertTrue(is_valid)
        
        # Second message should be accepted
        is_valid, error_msg, error_code = self.replay_validator.validate_message_ordering(
            msg2, "test_session"
        )
        self.assertTrue(is_valid)
        
        # Replay of first message should be rejected
        is_valid, error_msg, error_code = self.replay_validator.validate_message_ordering(
            msg3, "test_session"
        )
        self.assertFalse(is_valid)
        self.assertEqual(error_code, "REPLAY")
    
    def test_timestamp_validation(self):
        """Test timestamp validation."""
        current_time = int(time.time())
        
        # Valid timestamp (current time) - using valid base64
        msg_valid = ChatMessage(
            type="msg", seqno=1, ts=current_time, ct="dGVzdA==", sig="c2lnbmF0dXJl"
        )
        
        # Invalid timestamp (too old) - using valid base64
        msg_old = ChatMessage(
            type="msg", seqno=2, ts=current_time - 1000, ct="dGVzdA==", sig="c2lnbmF0dXJl"
        )
        
        # Valid message should pass
        is_valid, error_msg, error_code = self.replay_validator.validate_message_ordering(
            msg_valid, "test_session"
        )
        self.assertTrue(is_valid)
        
        # Old message should be rejected
        is_valid, error_msg, error_code = self.replay_validator.validate_message_ordering(
            msg_old, "test_session"
        )
        self.assertFalse(is_valid)
        self.assertEqual(error_code, "REPLAY")


if __name__ == '__main__':
    unittest.main()