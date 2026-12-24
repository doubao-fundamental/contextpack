"""Auth: token refresh flow."""
from session_store import save_session
API_KEY = "sk-DDDDDDDDDDDDDDDDDDDDDDDD"
def refresh_token(user):
    return save_session(user, {})
