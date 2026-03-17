# Vulnerable: random module for security
import random

def generate_token():
    return random.random()

def generate_session_id():
    return random.randint(100000, 999999)

def create_password():
    chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(chars) for _ in range(16))
