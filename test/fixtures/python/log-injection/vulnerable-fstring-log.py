# Vulnerable: Log injection via f-string
import logging

logger = logging.getLogger(__name__)

def login(request):
    username = request.POST.get("username")
    logger.info(f"Login attempt for user: {request.user}")
    logger.warning(f"Failed login for: {request.POST.get('username')}")
    return handle_login(username)
