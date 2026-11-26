"""
WEBFORTIFY - Application Configuration
Handles environment settings, database paths, scanner security parameters, and limits.
"""

import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = os.environ.get("WEBFORTIFY_DB_PATH", str(BASE_DIR / "database" / "webfortify.db"))
REPORTS_DIR = os.environ.get("WEBFORTIFY_REPORTS_DIR", str(BASE_DIR / "reports" / "generated"))
LOGS_DIR = os.environ.get("WEBFORTIFY_LOGS_DIR", str(BASE_DIR / "logs"))

# Ensure required run directories exist
os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)


class Config:
    """Base application configuration."""
    SECRET_KEY = os.environ.get("SECRET_KEY", "webfortify-dev-secret-key-3f89a8c1e2d4b5a6")
    DEBUG = os.environ.get("FLASK_DEBUG", "0") in ("1", "true", "True")
    TESTING = False
    DATABASE = DATABASE_PATH
    REPORTS_DIR = REPORTS_DIR

    # Scanner Operational Settings
    DEFAULT_TIMEOUT = int(os.environ.get("SCANNER_TIMEOUT", "10"))
    MAX_REDIRECTS = int(os.environ.get("SCANNER_MAX_REDIRECTS", "4"))
    REQUEST_DELAY = float(os.environ.get("SCANNER_REQUEST_DELAY", "0.3"))  # Polite rate limiting
    USER_AGENT = os.environ.get(
        "SCANNER_USER_AGENT",
        "WEBFORTIFY-Security-Audit/1.0 (+https://github.com/webfortify/scanner; Safe Academic Security Scanner)"
    )
    
    # SSRF & Anti-Abuse Protection
    SSRF_PROTECTION_ENABLED = True
    ALLOW_PRIVATE_IPS = False  # Strictly block RFC 1918, 127.0.0.0/8, 169.254.0.0/16, metadata
    BLOCKED_PORTS = {21, 22, 23, 25, 110, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017, 9200}
    ALLOWED_SCHEMES = {"http", "https"}

    # Sensitive Paths Allowlist (Safe educational probes for exposure verification)
    SENSITIVE_FILES = [
        "robots.txt",
        ".well-known/security.txt",
        "security.txt",
        ".git/HEAD",
        ".env",
        ".DS_Store",
        "backup.sql",
        "phpinfo.php",
        "server-status"
    ]


class TestConfig(Config):
    """Configuration used during automated testing."""
    TESTING = True
    DEBUG = True
    DATABASE = str(BASE_DIR / "database" / "test_webfortify.db")
    REQUEST_DELAY = 0.0
