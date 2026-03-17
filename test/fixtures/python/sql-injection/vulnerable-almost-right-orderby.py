# Vulnerable: "Almost right" — WHERE is parameterized but ORDER BY is interpolated
def search_users(name, sort_column):
    query = f"SELECT * FROM users WHERE name = %s ORDER BY {sort_column}"
    cursor.execute(query, (name,))
    return cursor.fetchall()
