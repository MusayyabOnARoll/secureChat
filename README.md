# SecureChat System

A console-based, PKI-enabled secure chat application demonstrating cryptographic primitives for Confidentiality, Integrity, Authenticity, and Non-Repudiation (CIANR).

## 🔒 Security Features

- **PKI Certificate Authentication**: Mutual certificate validation using self-signed CA
- **Diffie-Hellman Key Exchange**: Session key establishment with perfect forward secrecy
- **AES-128 Encryption**: Message confidentiality with PKCS#7 padding
- **RSA Digital Signatures**: Message integrity and authenticity verification
- **Replay Protection**: Sequence number and timestamp validation
- **Non-Repudiation**: Signed transcript receipts for audit trails

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐
│     Client      │    │     Server      │
├─────────────────┤    ├─────────────────┤
│ • Console UI    │    │ • TCP Listener  │
│ • Crypto Engine │◄──►│ • Session Mgmt  │
│ • Session Mgmt  │    │ • Crypto Engine │
│ • Transcript    │    │ • Database      │
└─────────────────┘    └─────────────────┘
         │                       │
         └───────────────────────┘
              TCP Connection
                (No TLS)

┌─────────────────────────────────────────┐
│            Certificate Authority         │
├─────────────────────────────────────────┤
│ • Root CA Certificate (Self-signed)     │
│ • Client Certificate (CA-signed)        │
│ • Server Certificate (CA-signed)        │
└─────────────────────────────────────────┘
```

## 📋 Prerequisites

- Python 3.8+
- SQL Server (LocalDB or full instance)
- Required Python packages (see requirements.txt)

## 🚀 Installation & Setup

### 1. Clone Repository
```bash
git clone <https://github.com/i220862/secureChat-musayyab/tree/main>
cd securechat-skeleton
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Generate Certificates
```bash
# Generate CA certificate
python scripts/gen_ca.py

# Generate server certificate
python scripts/gen_cert.py localhost server

# Generate client certificate  
python scripts/gen_cert.py client1 client
```

### 4. Database Setup
The system uses SQL Server LocalDB by default. Ensure SQL Server is installed and running.

## 🎮 Usage

### Starting the Server
```bash
python -m app.server
```

**Expected Output:**
```
=== SecureChat Server ===
Server initialized on localhost:8443
Initializing database...
Database initialized successfully
Server listening on localhost:8443
```

### Starting the Client
```bash
python -m app.client
```

**Expected Output:**
```
=== SecureChat Client ===
Connected to server at localhost:8443
Starting certificate exchange...
Server certificate validated successfully (CN: localhost)
Server certificate fingerprint: 879a3cd1c495369f72593e105a24dc30b399b31a04299f832947099b809aa2e6

=== User Authentication ===
Establishing secure channel for credentials...
Temporary key established for credential encryption

Choose action:
1. Register new account
2. Login existing account
Enter choice (1 or 2):
```

### Sample Session Flow

#### 1. User Registration
```
Enter choice (1 or 2): 1

--- User Registration ---
Enter email: user@example.com
Enter username: testuser
Enter password: password123
Registration successful!
```

#### 2. Key Exchange
```
=== Key Exchange ===
Establishing session key...
Session key established successfully!

Connection, authentication, and key exchange successful!
```

#### 3. Secure Messaging
```
=== Secure Chat Session ===
Type messages to send. Type '/quit' to exit.
==================================================
Hello, this is a secure message!
[SENT] Hello, this is a secure message!

How are you doing?
[SENT] How are you doing?

/quit
Exiting chat...
Generating session receipt...
Session receipt sent successfully
[RECEIPT] Received session receipt from peer
  Transcript hash: 7874127289466fa814afd3cf0af85fa524ee8b68e563fe08c75bdd8566df356c
  Messages: 1 - 2
```

## 📁 Project Structure

```
securechat-skeleton/
├── app/
│   ├── client.py              # Client application
│   ├── server.py              # Server application
│   ├── common/
│   │   ├── protocol.py        # Pydantic message models
│   │   ├── utils.py           # Utility functions
│   │   ├── session.py         # Session management
│   │   ├── control_plane.py   # Authentication protocol
│   │   ├── message_crypto.py  # Message encryption/decryption
│   │   └── sequence.py        # Replay protection
│   ├── crypto/
│   │   ├── aes.py            # AES encryption
│   │   ├── dh.py             # Diffie-Hellman key exchange
│   │   ├── pki.py            # Certificate validation
│   │   └── sign.py           # RSA signing
│   └── storage/
│       ├── db.py             # Database operations
│       └── transcript.py     # Transcript management
├── scripts/
│   ├── gen_ca.py             # CA certificate generation
│   └── gen_cert.py           # Certificate generation
├── tests/
│   ├── test_certificate_tampering.py
│   └── test_message_integration.py

```

## 🔧 Configuration

### Database Configuration
Edit `app/storage/db.py` to modify database connection settings:
```python
CONNECTION_STRING = "Driver={ODBC Driver 17 for SQL Server};Server=(localdb)\\MSSQLLocalDB;Database=SecureChat;Trusted_Connection=yes;"
```

### Network Configuration
Default server settings (modify in `app/server.py` and `app/client.py`):
- **Host**: localhost
- **Port**: 8443

### Certificate Paths
Default certificate locations:
- CA Certificate: `ca_cert.pem`
- Server Certificate: `localhost_server_cert.pem`
- Server Private Key: `localhost_server_key.pem`
- Client Certificate: `client1_client_cert.pem`
- Client Private Key: `client1_client_key.pem`

## 🧪 Testing

### Run Unit Tests
```bash
python -m pytest tests/ -v
```

### Manual Security Testing
```bash
# Test certificate validation
python tests/manual/test_pki.py

# Test message integrity
python -m pytest tests/test_message_integration.py -v

# Test certificate tampering detection
python -m pytest tests/test_certificate_tampering.py -v
```

## 📊 Sample Input/Output Formats

### Protocol Messages

#### Certificate Exchange
```json
{
  "type": "hello",
  "cert": "-----BEGIN CERTIFICATE-----\nMIID0zCCA...\n-----END CERTIFICATE-----",
  "nonce": "randomBase64Nonce=="
}
```

#### Encrypted Chat Message
```json
{
  "type": "msg",
  "seqno": 1,
  "ts": 1700000000,
  "ct": "encryptedBase64Content==",
  "sig": "rsaSignatureBase64=="
}
```

#### Session Receipt
```json
{
  "type": "receipt",
  "peer": "8353aa4a6e3bf4f290bfa1ca7faa71c04147b5409e7e0cd93fe57fab4624fbb5",
  "first_seq": 1,
  "last_seq": 5,
  "transcript_sha256": "7874127289466fa814afd3cf0af85fa524ee8b68e563fe08c75bdd8566df356c",
  "sig": "receiptSignatureBase64=="
}
```

### Transcript Format
```
# SecureChat Transcript - Peer: 8353aa4a6e3bf4f290bfa1ca7faa71c04147b5409e7e0cd93fe57fab4624fbb5
# Started: 2024-11-16T10:30:00.000000Z
# Format: seqno|timestamp|ciphertext|signature|peer_cert_fingerprint
1|1700000000|encryptedContent==|signature==|8353aa4a6e3bf4f290bfa1ca7faa71c04147b5409e7e0cd93fe57fab4624fbb5
2|1700000001|encryptedContent2==|signature2==|8353aa4a6e3bf4f290bfa1ca7faa71c04147b5409e7e0cd93fe57fab4624fbb5
```

## 🔍 Troubleshooting

### Common Issues

1. **Certificate Validation Errors**
   - Ensure certificates are generated correctly
   - Check certificate file paths and permissions

2. **Database Connection Issues**
   - Verify SQL Server is running
   - Check connection string in `app/storage/db.py`

3. **Port Already in Use**
   - Change port in server configuration
   - Kill existing processes using the port

4. **Import Errors**
   - Ensure all dependencies are installed
   - Check Python path and virtual environment

## 🛡️ Security Considerations

- Private keys are never transmitted over the network
- Session keys are derived fresh for each session
- All cryptographic operations are explicit at application layer
- Transcript files provide complete audit trail
- Certificate validation prevents man-in-the-middle attacks

## 📚 References

- [Cryptography Library Documentation](https://cryptography.io/)
- [Pydantic Documentation](https://pydantic-docs.helpmanual.io/)
- [RFC 3526 - DH Groups](https://tools.ietf.org/html/rfc3526)
- [PKCS#1 v1.5 Signature Standard](https://tools.ietf.org/html/rfc3447)

## 📄 License

This project is developed for educational purposes as part of a cryptography and network security course.

## 🔗 Repository

GitHub Repository: [https://github.com/i220862/secureChat-musayyab/tree/main]

---

**Note**: This system is designed for educational purposes to demonstrate cryptographic concepts. For production use, additional security hardening and code review would be required.