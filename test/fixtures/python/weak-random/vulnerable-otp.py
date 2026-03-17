import random
import smtplib
from datetime import datetime, timedelta

def generate_otp() -> str:
    # Vulnerable: random is not cryptographically secure
    otp = random.randint(100000, 999999)
    return str(otp)

def send_otp(email: str) -> dict:
    otp = generate_otp()
    expiry = datetime.utcnow() + timedelta(minutes=5)

    # store OTP in DB and send via email
    return {"otp": otp, "expiry": expiry.isoformat()}
