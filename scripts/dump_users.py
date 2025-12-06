"""
Utility script to dump all users and their authentication data from the database.
Displays: id, email, username, salt (hex), pwd_hash, created_at

WARNING: This script outputs sensitive authentication data. Use with caution.
"""

import sys
import os
import binascii

# Add repo root to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.storage.db import db_connection, DatabaseError


def display_users():
    """Query and display all users with their authentication data."""
    try:
        # Connect to database
        conn = db_connection.get_connection()
        cursor = db_connection.get_dict_cursor(conn)
        
        # Query all users
        query = "SELECT id, email, username, salt, pwd_hash, created_at FROM users ORDER BY id"
        cursor.execute(query)
        users = cursor.fetchall()
        
        if not users:
            print("No users found in database")
            cursor.close()
            conn.close()
            return
        
        # Display header
        print("\n" + "=" * 140)
        print("USER DATABASE DUMP")
        print("=" * 140)
        print(f"Total users: {len(users)}\n")
        
        # Display each user
        for i, user in enumerate(users, 1):
            print(f"\n{'─' * 140}")
            print(f"User #{i}")
            print(f"{'─' * 140}")
            print(f"  ID:         {user['id']}")
            print(f"  Email:      {user['email']}")
            print(f"  Username:   {user['username']}")
            print(f"  Created:    {user['created_at']}")
            
            # Display salt as hex
            if isinstance(user['salt'], bytes):
                salt_hex = binascii.hexlify(user['salt']).decode('utf-8')
            else:
                salt_hex = user['salt']  # Already hex string or similar
            print(f"  Salt (hex): {salt_hex}")
            
            # Display password hash
            print(f"  Pwd Hash:   {user['pwd_hash']}")
        
        # Display summary table
        print(f"\n\n{'=' * 140}")
        print("📋 SUMMARY TABLE")
        print(f"{'=' * 140}\n")
        print(f"{'ID':<5} {'Email':<45} {'Username':<30} {'Salt (hex)':<35} {'Pwd Hash (first 16 chars)':<25}")
        print("─" * 140)
        
        for user in users:
            user_id = user['id']
            email = str(user['email'])[:44]
            username = str(user['username'])[:29]
            
            if isinstance(user['salt'], bytes):
                salt_hex = binascii.hexlify(user['salt']).decode('utf-8')[:34]
            else:
                salt_hex = str(user['salt'])[:34]
            
            pwd_hash_short = str(user['pwd_hash'])[:16] if user['pwd_hash'] else "N/A"
            
            print(f"{user_id:<5} {email:<45} {username:<30} {salt_hex:<35} {pwd_hash_short:<25}")
        
        print("\n" + "=" * 140 + "\n")
        
        cursor.close()
        conn.close()
        
    except DatabaseError as e:
        print(f"Database Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error querying database: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    display_users()
