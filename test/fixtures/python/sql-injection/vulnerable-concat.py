import psycopg2

conn = psycopg2.connect(dsn="postgresql://localhost/mydb")

def get_user_by_username(username: str):
    cursor = conn.cursor()
    # Vulnerable: string concatenation builds the SQL query
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()

def search_products(name: str, category: str):
    cursor = conn.cursor()
    sql = "SELECT * FROM products WHERE name LIKE '%" + name + "%'"
    if category:
        sql = sql + " AND category = '" + category + "'"
    cursor.execute(sql)
    return cursor.fetchall()
