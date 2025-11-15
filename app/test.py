from app.db import get_connection, get_dict_cursor

conn = get_connection()
cursor = get_dict_cursor(conn)

cursor.execute("SELECT @@VERSION AS version")
print(cursor.fetchone())
