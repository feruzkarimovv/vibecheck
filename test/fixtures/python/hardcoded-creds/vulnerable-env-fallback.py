import os
import hmac
import hashlib

# Vulnerable: hardcoded fallback secret used when env var is not set
SECRET_KEY = os.getenv("SECRET_KEY", "fallback-secret-do-not-use-in-prod")
DB_PASSWORD = os.getenv("DB_PASSWORD", "admin1234")
STRIPE_SECRET = os.getenv("STRIPE_SECRET_KEY", "sk_live_abc123hardcoded")

def sign_payload(payload: str) -> str:
    return hmac.new(
        SECRET_KEY.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()
