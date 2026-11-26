"""
Unit Tests for Vulnerability Detection Modules
"""

import pytest
from unittest.mock import MagicMock
import requests
from modules.headers_checker import check_security_headers
from modules.csrf_checker import check_csrf_protection
from modules.cookie_checker import check_cookies


def test_headers_checker_missing_defenses():
    # Mock response without security headers
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.headers = {
        "content-type": "text/html",
        "server": "Apache/2.4.41 (Ubuntu)"
    }
    findings = check_security_headers("https://example.com", mock_resp)

    names = [f["name"] for f in findings]
    assert any("HSTS" in n for n in names)
    assert any("Content-Security-Policy" in n for n in names)
    assert any("X-Frame-Options" in n for n in names)
    assert any("Server Software Information Disclosure" in n for n in names)


def test_headers_checker_good_headers():
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()"
    }
    findings = check_security_headers("https://example.com", mock_resp)
    # No missing header findings
    critical_or_high = [f for f in findings if f["severity"] in ("Critical", "High")]
    assert len(critical_or_high) == 0


def test_csrf_checker_unprotected_post_form():
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.headers = {"content-type": "text/html"}
    mock_resp.text = """
    <html>
      <body>
        <form method="POST" action="/update-email">
          <input type="text" name="email" />
          <button type="submit">Submit</button>
        </form>
      </body>
    </html>
    """
    findings = check_csrf_protection("https://example.com/profile", mock_resp)
    assert len(findings) == 1
    assert "Missing Anti-CSRF Token" in findings[0]["name"]
    assert findings[0]["severity"] == "High"


def test_csrf_checker_protected_form():
    mock_resp = MagicMock(spec=requests.Response)
    mock_resp.headers = {"content-type": "text/html"}
    mock_resp.text = """
    <html>
      <body>
        <form method="POST" action="/update-email">
          <input type="hidden" name="csrf_token" value="abc123xyz" />
          <input type="text" name="email" />
          <button type="submit">Submit</button>
        </form>
      </body>
    </html>
    """
    findings = check_csrf_protection("https://example.com/profile", mock_resp)
    assert len(findings) == 0
