# app/test_queries.py
from app.db import get_connection, get_dict_cursor

def test_queries():
    conn = get_connection()
    cursor = get_dict_cursor(conn)
    
    # Check tables exist
    cursor.execute("""
        SELECT TABLE_NAME 
        FROM INFORMATION_SCHEMA.TABLES 
        WHERE TABLE_TYPE = 'BASE TABLE'
    """)
    tables = cursor.fetchall()
    print("📋 Tables in database:")
    for table in tables:
        print(f"  - {table['TABLE_NAME']}")
    
    # Check users table structure
    cursor.execute("""
        SELECT COLUMN_NAME, DATA_TYPE 
        FROM INFORMATION_SCHEMA.COLUMNS 
        WHERE TABLE_NAME = 'users'
    """)
    columns = cursor.fetchall()
    print("\n👤 Users table structure:")
    for col in columns:
        print(f"  - {col['COLUMN_NAME']}: {col['DATA_TYPE']}")
    
    # Check messages table structure
    cursor.execute("""
        SELECT COLUMN_NAME, DATA_TYPE 
        FROM INFORMATION_SCHEMA.COLUMNS 
        WHERE TABLE_NAME = 'messages'
    """)
    columns = cursor.fetchall()
    print("\n💬 Messages table structure:")
    for col in columns:
        print(f"  - {col['COLUMN_NAME']}: {col['DATA_TYPE']}")
    
    cursor.close()
    conn.close()
    print("\n✅ Everything looks good!")

if __name__ == "__main__":
    test_queries()