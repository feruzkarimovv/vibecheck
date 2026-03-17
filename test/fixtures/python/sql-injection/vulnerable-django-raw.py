from django.db import connection
from myapp.models import Product

def search_products(request):
    query = request.GET.get('q', '')
    category = request.GET.get('category', '')

    # Vulnerable: f-string interpolation in raw SQL
    products = Product.objects.raw(
        f"SELECT * FROM myapp_product WHERE name LIKE '%{query}%' AND category = '{category}'"
    )
    return list(products)

def get_user_orders(user_id):
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT * FROM orders WHERE user_id = {user_id}")
        return cursor.fetchall()
