# Safe: Structured logging
import logging

logger = logging.getLogger(__name__)

def login(request):
    logger.info("Login attempt", extra={"user": request.user.id})
    logger.warning("Failed login", extra={"username": request.POST.get("username")})
