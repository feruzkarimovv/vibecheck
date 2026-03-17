# Safe: All secrets from environment variables
import os

OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]
JWT_SECRET = os.getenv("JWT_SECRET")
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///dev.db")
