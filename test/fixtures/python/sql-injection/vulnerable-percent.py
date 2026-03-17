# Vulnerable: %-formatting SQL injection
def get_order(order_id):
    query = "SELECT * FROM orders WHERE id = %s" % order_id
    cursor.execute(query)
    return cursor.fetchone()
