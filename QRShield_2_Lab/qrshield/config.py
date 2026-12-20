"""Shared paths and settings."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "qrshield.db"
BLOCKLIST_PATH = DATA_DIR / "blocklist.txt"
SECRET_KEY_PATH = DATA_DIR / "secret.key"

# Optional: Google Safe Browsing API key (set env var SAFE_BROWSING_API_KEY).
SAFE_BROWSING_API_KEY = os.environ.get("SAFE_BROWSING_API_KEY", "").strip()

# Risk thresholds (score 0-100)
MEDIUM_THRESHOLD = 30
HIGH_THRESHOLD = 60


def secret_key() -> str:
    """Flask session key, created once and kept on disk."""
    if SECRET_KEY_PATH.exists():
        return SECRET_KEY_PATH.read_text().strip()
    key = secrets.token_hex(32)
    SECRET_KEY_PATH.write_text(key)
    return key
