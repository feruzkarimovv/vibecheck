import logging

logger = logging.getLogger(__name__)

def handle_login(request):
    username = request.POST.get('username')
    ip = request.META.get('REMOTE_ADDR')

    # Vulnerable: user-controlled data interpolated into log message
    logger.info("Login attempt for user %s from %s" % (username, ip))

    user = authenticate(username=username, password=request.POST.get('password'))
    if not user:
        logger.warning("Failed login for user %s" % username)
        return None

    logger.info("Successful login: user=%s ip=%s" % (username, ip))
    return user
