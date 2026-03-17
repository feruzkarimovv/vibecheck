# Safe: Parameterized queries
def get_user(username):
    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
    return cursor.fetchone()

def search_products(term):
    cursor.execute(
        "SELECT * FROM products WHERE name LIKE %s",
        (f"%{term}%",)
    )
    return cursor.fetchall()
