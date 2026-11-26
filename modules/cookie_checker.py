"""
WEBFORTIFY - Cookie Security & Flag Analyzer
Validates session identifiers and cookies for Secure, HttpOnly, and SameSite protection flags.
"""

from typing import List, Dict, Any
import requests
from http.cookies import SimpleCookie


def check_cookies(
    target_url: str,
    response: requests.Response
) -> List[Dict[str, Any]]:
    """
    Analyzes all Set-Cookie headers in the HTTP response for compliance with security best practices.
    """
    findings = []
    is_https = target_url.lower().startswith("https://")

    # Extract all Set-Cookie header lines
    # Note: requests combines multiple headers or provides raw responses
    raw_cookies = []
    if "set-cookie" in response.headers:
        # In requests, getlist or raw may exist, but response.cookies is an easy iterator
        raw_cookie_header = response.headers.get("set-cookie", "")
        raw_cookies.append(raw_cookie_header)

    # Inspect requests cookie jar
    for cookie in response.cookies:
        cookie_name = cookie.name
        is_secure = cookie.secure
        has_httponly = cookie.has_nonstandard_attr("HttpOnly") or cookie.has_nonstandard_attr("httponly")
        samesite = cookie.get_nonstandard_attr("SameSite") or cookie.get_nonstandard_attr("samesite")

        # 1. HttpOnly Check
        if not has_httponly:
            findings.append({
                "name": f"Missing 'HttpOnly' Flag on Cookie ('{cookie_name}')",
                "severity": "Medium",
                "category": "Cookie Security",
                "affected_url": target_url,
                "description": (
                    f"The cookie '{cookie_name}' was issued without the 'HttpOnly' security attribute. "
                    "This attribute instructs the web browser that the cookie must not be accessible via client-side scripts."
                ),
                "evidence": f"Cookie Name: {cookie_name}; HttpOnly: False; Domain: {cookie.domain or 'Current'}",
                "impact": (
                    "If a Cross-Site Scripting (XSS) vulnerability exists on the application, an attacker can access "
                    "document.cookie and exfiltrate session credentials or authentication tokens."
                ),
                "remediation": f"Ensure the web application sets the 'HttpOnly' flag when generating '{cookie_name}'.",
                "cwe_id": "CWE-1004",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })

        # 2. Secure Flag Check
        if is_https and not is_secure:
            findings.append({
                "name": f"Missing 'Secure' Flag on Cookie ('{cookie_name}')",
                "severity": "Medium",
                "category": "Cookie Security",
                "affected_url": target_url,
                "description": (
                    f"The cookie '{cookie_name}' is transmitted over HTTPS but lacks the 'Secure' attribute. "
                    "The 'Secure' directive ensures cookies are only transmitted through encrypted channels."
                ),
                "evidence": f"Cookie Name: {cookie_name}; Secure: False",
                "impact": (
                    "If a user is downgraded to HTTP or visits an insecure link on the same domain, the browser "
                    "will transmit this cookie in plaintext, allowing eavesdropping and session hijacking."
                ),
                "remediation": f"Append the '; Secure' directive when issuing '{cookie_name}'.",
                "cwe_id": "CWE-614",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })

        # 3. SameSite Flag Check
        if not samesite:
            findings.append({
                "name": f"Missing 'SameSite' Attribute on Cookie ('{cookie_name}')",
                "severity": "Low",
                "category": "Cookie Security",
                "affected_url": target_url,
                "description": (
                    f"The cookie '{cookie_name}' lacks an explicit 'SameSite' attribute (Lax or Strict). "
                    "The SameSite attribute prevents the browser from sending this cookie along with cross-site requests."
                ),
                "evidence": f"Cookie Name: {cookie_name}; SameSite: Not Specified",
                "impact": "Increases susceptibility to Cross-Site Request Forgery (CSRF) in older or non-default browser configurations.",
                "remediation": f"Set 'SameSite=Lax' or 'SameSite=Strict' on the '{cookie_name}' cookie.",
                "cwe_id": "CWE-1275",
                "owasp_category": "A01:2021-Broken Access Control"
            })
        elif samesite.lower() == "none" and not is_secure:
            findings.append({
                "name": f"Insecure 'SameSite=None' Without 'Secure' on Cookie ('{cookie_name}')",
                "severity": "Medium",
                "category": "Cookie Security",
                "affected_url": target_url,
                "description": f"The cookie '{cookie_name}' is declared with 'SameSite=None' but does not specify 'Secure'.",
                "evidence": f"Cookie Name: {cookie_name}; SameSite=None; Secure: False",
                "impact": "Modern browsers reject cookies configured this way, potentially breaking authentication or leaving sessions exposed.",
                "remediation": "Always combine 'SameSite=None' with the 'Secure' directive.",
                "cwe_id": "CWE-1275",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })

    return findings
