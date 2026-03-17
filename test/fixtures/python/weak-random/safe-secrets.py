# Safe: Using secrets module
import secrets

def generate_token():
    return secrets.token_hex(32)

def generate_session_id():
    return secrets.token_urlsafe(24)
