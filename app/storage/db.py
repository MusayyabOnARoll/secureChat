"""SQL Server users table + salted hashing (no chat storage)."""
import os
import hashlib
import secrets
from typing import Optional, Tuple
from decouple import config
import pymssql

# Optional import for fallback
try:
    import pyodbc
    PYODBC_AVAILABLE = True
except ImportError:
    pyodbc = None
    PYODBC_AVAILABLE = False

# Database configuration
DB_HOST = config("DB_HOST", default="localhost")
DB_USER = config("DB_USER", default="")
DB_PASSWORD = config("DB_PASS", default="")  # Using DB_PASS to match .env
DB_NAME = config("DB_NAME", default="master")

class DatabaseError(Exception):
    """Custom exception for database operations"""
    pass

class DatabaseConnection:
    """Database connection manager with connection pooling and error handling"""
    
    def __init__(self):
        self._connection = None
    
    def _pymssql_connect(self):
        """Try SQL auth via pymssql (requires DB_USER & DB_PASSWORD)."""
        return pymssql.connect(
            server=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD,
            database=DB_NAME,
            as_dict=True
        )
    
    def _pyodbc_trusted_connect(self):
        """Trusted connection via pyodbc (Windows Integrated Auth)."""
        if not PYODBC_AVAILABLE:
            raise DatabaseError("pyodbc is not installed. Install it to use Integrated Auth fallback.")
        
        # Try multiple ODBC drivers
        drivers = [
            "ODBC Driver 18 for SQL Server",
            "ODBC Driver 17 for SQL Server", 
            "SQL Server"
        ]
        
        last_error = None
        for driver in drivers:
            try:
                conn_str = (
                    f"DRIVER={{{driver}}};"
                    f"SERVER={DB_HOST};"
                    f"DATABASE={DB_NAME};"
                    "Trusted_Connection=yes;"
                    "TrustServerCertificate=yes;"
                )
                return pyodbc.connect(conn_str, autocommit=False)
            except pyodbc.Error as e:
                last_error = e
                continue
        
        raise DatabaseError(f"Could not connect with any ODBC driver. Last error: {last_error}")
    
    def get_connection(self):
        """
        Return a DB connection object with error handling.
        - If DB_PASSWORD is set -> use pymssql with SQL auth.
        - Else -> attempt pyodbc Trusted Connection.
        """
        try:
            # If user provided SQL credentials, use pymssql SQL auth
            if DB_USER and DB_PASSWORD:
                return self._pymssql_connect()
            
            # No password -> try ODBC trusted connection
            return self._pyodbc_trusted_connect()
            
        except Exception as e:
            raise DatabaseError(f"Failed to establish database connection: {e}")
    
    def get_dict_cursor(self, conn):
        """
        Return a cursor that yields dict rows for both connection types.
        """
        # pymssql connection - as_dict=True already set in connection
        if hasattr(conn, "cursor") and "pymssql" in str(type(conn)):
            return conn.cursor()

        # pyodbc connection
        if PYODBC_AVAILABLE and hasattr(conn, "cursor"):
            class PyODBCDictCursor:
                def __init__(self, conn):
                    self._cur = conn.cursor()
                    self._columns = None

                def execute(self, *args, **kwargs):
                    res = self._cur.execute(*args, **kwargs)
                    # Update column names after execute
                    if self._cur.description:
                        self._columns = [col[0] for col in self._cur.description]
                    return res

                def fetchone(self):
                    row = self._cur.fetchone()
                    if row is None:
                        return None
                    return dict(zip(self._columns, row))

                def fetchall(self):
                    rows = self._cur.fetchall()
                    return [dict(zip(self._columns, r)) for r in rows]

                def close(self):
                    self._cur.close()

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc_val, exc_tb):
                    self.close()

            return PyODBCDictCursor(conn)

        # Fallback: plain cursor
        return conn.cursor()
    
    def test_connection(self) -> bool:
        """Test database connection"""
        try:
            conn = self.get_connection()
            cursor = self.get_dict_cursor(conn)
            cursor.execute("SELECT @@VERSION as version")
            result = cursor.fetchone()
            cursor.close()
            conn.close()
            return True
        except Exception:
            return False

# Global database connection instance
db_connection = DatabaseConnection()

def initialize_database():
    """Initialize the database schema for users table"""
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        # Create users table if it doesn't exist
        create_table_sql = """
        IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='users' AND xtype='U')
        CREATE TABLE users (
            id INT IDENTITY(1,1) PRIMARY KEY,
            email NVARCHAR(255) UNIQUE NOT NULL,
            username NVARCHAR(255) UNIQUE NOT NULL,
            salt VARBINARY(16) NOT NULL,
            pwd_hash CHAR(64) NOT NULL,
            created_at DATETIME2 DEFAULT GETDATE()
        );
        """
        
        cursor.execute(create_table_sql)
        conn.commit()
        cursor.close()
        conn.close()
        
    except Exception as e:
        raise DatabaseError(f"Failed to initialize database: {e}")

def generate_salt() -> bytes:
    """Generate a cryptographically secure 16-byte salt"""
    return secrets.token_bytes(16)

def hash_password(password: str, salt: bytes) -> str:
    """
    Compute salted password hash as SHA256(salt || password)
    Returns hex-encoded hash string
    """
    # Concatenate salt and password bytes
    password_bytes = password.encode('utf-8')
    salted_password = salt + password_bytes
    
    # Compute SHA-256 hash
    hash_obj = hashlib.sha256(salted_password)
    return hash_obj.hexdigest()

def register_user(email: str, username: str, password: str) -> bool:
    """
    Register a new user with salted password hash.
    Returns True if successful, False if user already exists.
    Raises DatabaseError for other database issues.
    """
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        # Check if email or username already exists
        check_sql = """
        SELECT COUNT(*) as count FROM users 
        WHERE email = ? OR username = ?
        """
        cursor.execute(check_sql, (email, username))
        result = cursor.fetchone()
        
        if result['count'] > 0:
            cursor.close()
            conn.close()
            return False  # User already exists
        
        # Generate salt and hash password
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)
        
        # Insert new user
        insert_sql = """
        INSERT INTO users (email, username, salt, pwd_hash)
        VALUES (?, ?, ?, ?)
        """
        cursor.execute(insert_sql, (email, username, salt, pwd_hash))
        conn.commit()
        
        cursor.close()
        conn.close()
        return True
        
    except Exception as e:
        raise DatabaseError(f"Failed to register user: {e}")

def check_user_exists(email: str = None, username: str = None) -> bool:
    """
    Check if a user exists by email or username.
    Returns True if user exists, False otherwise.
    """
    if not email and not username:
        raise ValueError("Either email or username must be provided")
    
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        if email and username:
            sql = "SELECT COUNT(*) as count FROM users WHERE email = ? OR username = ?"
            cursor.execute(sql, (email, username))
        elif email:
            sql = "SELECT COUNT(*) as count FROM users WHERE email = ?"
            cursor.execute(sql, (email,))
        else:
            sql = "SELECT COUNT(*) as count FROM users WHERE username = ?"
            cursor.execute(sql, (username,))
        
        result = cursor.fetchone()
        cursor.close()
        conn.close()
        
        return result['count'] > 0
        
    except Exception as e:
        raise DatabaseError(f"Failed to check user existence: {e}")

def get_user_salt(email: str) -> Optional[bytes]:
    """
    Retrieve the salt for a user by email.
    Returns salt bytes if user exists, None otherwise.
    """
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        sql = "SELECT salt FROM users WHERE email = ?"
        cursor.execute(sql, (email,))
        result = cursor.fetchone()
        
        cursor.close()
        conn.close()
        
        if result:
            return result['salt']
        return None
        
    except Exception as e:
        raise DatabaseError(f"Failed to retrieve user salt: {e}")

def authenticate_user(email: str, password: str) -> bool:
    """
    Authenticate a user by verifying password against stored hash.
    Returns True if authentication successful, False otherwise.
    """
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        # Get user's salt and password hash
        sql = "SELECT salt, pwd_hash FROM users WHERE email = ?"
        cursor.execute(sql, (email,))
        result = cursor.fetchone()
        
        cursor.close()
        conn.close()
        
        if not result:
            return False  # User not found
        
        # Verify password by computing hash with stored salt
        stored_salt = result['salt']
        stored_hash = result['pwd_hash']
        computed_hash = hash_password(password, stored_salt)
        
        # Compare hashes (constant-time comparison for security)
        return secrets.compare_digest(computed_hash, stored_hash)
        
    except Exception as e:
        raise DatabaseError(f"Failed to authenticate user: {e}")

def get_user_info(email: str) -> Optional[dict]:
    """
    Get user information by email.
    Returns dict with user info if found, None otherwise.
    """
    try:
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        sql = """
        SELECT id, email, username, created_at 
        FROM users WHERE email = ?
        """
        cursor.execute(sql, (email,))
        result = cursor.fetchone()
        
        cursor.close()
        conn.close()
        
        return result
        
    except Exception as e:
        raise DatabaseError(f"Failed to retrieve user info: {e}")

# Authentication result handling
class AuthResult:
    """Class to represent authentication results"""
    
    def __init__(self, success: bool, user_info: Optional[dict] = None, error: Optional[str] = None):
        self.success = success
        self.user_info = user_info
        self.error = error
    
    def __bool__(self):
        return self.success

def authenticate_user_detailed(email: str, password: str) -> AuthResult:
    """
    Authenticate user with detailed result information.
    Returns AuthResult object with success status, user info, and error details.
    """
    try:
        # Check if user exists
        if not check_user_exists(email=email):
            return AuthResult(False, error="User not found")
        
        # Authenticate password
        if not authenticate_user(email, password):
            return AuthResult(False, error="Invalid password")
        
        # Get user information
        user_info = get_user_info(email)
        return AuthResult(True, user_info=user_info)
        
    except DatabaseError as e:
        return AuthResult(False, error=str(e))
    except Exception as e:
        return AuthResult(False, error=f"Authentication failed: {e}")