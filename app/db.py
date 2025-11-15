# app/db.py
import os
import pymssql
from decouple import config

# Optional import for fallback
try:
    import pyodbc
    PYODBC_AVAILABLE = True
except ImportError:
    pyodbc = None
    PYODBC_AVAILABLE = False

DB_HOST = config("DB_HOST", default="localhost")
DB_USER = config("DB_USER", default="")
DB_PASSWORD = config("DB_PASSWORD", default="")
DB_NAME = config("DB_NAME", default="master")

def _pymssql_connect():
    """Try SQL auth via pymssql (requires DB_USER & DB_PASSWORD)."""
    return pymssql.connect(
        server=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        as_dict=True  # Add this for dict cursor support
    )

def _pyodbc_trusted_connect():
    """Trusted connection via pyodbc (Windows Integrated Auth)."""
    if not PYODBC_AVAILABLE:
        raise RuntimeError("pyodbc is not installed. Install it to use Integrated Auth fallback.")
    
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
                "TrustServerCertificate=yes;"  # Add this for SSL certificate issues
            )
            return pyodbc.connect(conn_str, autocommit=False)
        except pyodbc.Error as e:
            last_error = e
            continue
    
    raise RuntimeError(f"Could not connect with any ODBC driver. Last error: {last_error}")

def get_connection():
    """
    Return a DB connection object.
    - If DB_PASSWORD is set -> use pymssql with SQL auth.
    - Else -> attempt pyodbc Trusted Connection.
    """
    # If user provided SQL credentials, use pymssql SQL auth
    if DB_USER and DB_PASSWORD:
        try:
            return _pymssql_connect()
        except Exception as e:
            raise RuntimeError(
                f"Failed to connect using SQL Authentication via pymssql. "
                f"Check DB_HOST, DB_USER, DB_PASSWORD in .env. Original error: {e}"
            ) from e

    # No password -> try ODBC trusted connection
    try:
        return _pyodbc_trusted_connect()
    except Exception as e:
        raise RuntimeError(
            "Failed to connect using Integrated Authentication via pyodbc. "
            "Either install the Microsoft ODBC Driver and pyodbc, OR set DB_USER/DB_PASSWORD in .env for SQL auth. "
            f"Original error: {e}"
        ) from e

def get_dict_cursor(conn):
    """
    Return a cursor that yields dict rows for both connection types.
    For pymssql: cursor(as_dict=True) already set in connection
    For pyodbc: we wrap rows into dicts using column names.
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

def test_connection():
    """Test database connection"""
    try:
        conn = get_connection()
        cursor = get_dict_cursor(conn)
        cursor.execute("SELECT @@VERSION as version, DB_NAME() as database")
        result = cursor.fetchone()
        print("✅ Connected successfully!")
        print(f"📌 Database: {result['database']}")
        print(f"📌 Version: {result['version'][:80]}")
        cursor.close()
        conn.close()
        return True
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        return False

if __name__ == "__main__":
    test_connection()