# Safe: Django ORM filter (no raw SQL)
from myapp.models import User

def get_user(username):
    return User.objects.filter(username=username).first()

def search_products(term):
    return Product.objects.filter(name__icontains=term)
