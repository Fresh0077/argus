ALLOWED_SORT = {"name": "name", "created": "created_at"}

def list_users(conn, sort):
    column = ALLOWED_SORT.get(sort, "id")
    query = f"SELECT * FROM users ORDER BY {column}"
    return conn.execute(query).fetchall()
