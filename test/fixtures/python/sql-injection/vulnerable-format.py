# Vulnerable: .format() SQL injection
def get_order(order_id):
    query = "SELECT * FROM orders WHERE id = {}".format(order_id)
    cursor.execute(query)
    return cursor.fetchone()

def get_user_format(username):
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(username))
    return cursor.fetchone()
