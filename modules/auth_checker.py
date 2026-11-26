"""
WEBFORTIFY - Broken Authentication & Login Surface Auditor
Examines authentication forms and sensitive endpoints for missing security controls
without attempting unauthorized login or credentials stuffing.
"""

from typing import List, Dict, Any
import requests
from bs4 import BeautifulSoup


def check_authentication_indicators(
    target_url: str,
    response: requests.Response
) -> List[Dict[str, Any]]:
    """
    Passively inspects the webpage for authentication forms and evaluates security controls.
    """
    findings = []
    is_https = target_url.lower().startswith("https://")
    content_type = response.headers.get("content-type", "").lower()

    if "text/html" not in content_type and not response.text.strip().startswith("<"):
        return findings

    soup = BeautifulSoup(response.text, "html.parser")
    password_inputs = soup.find_all("input", attrs={"type": "password"})

    # 1. Unencrypted Password Transmission
    if password_inputs and not is_https:
        findings.append({
            "name": "Password Authentication Form Served Over Cleartext HTTP",
            "severity": "Critical",
            "category": "Broken Authentication",
            "affected_url": target_url,
            "description": (
                "Detected an HTML login or password submission form hosted on an unencrypted HTTP connection. "
                "Credentials entered by users will be transmitted over the network in cleartext."
            ),
            "evidence": f"Found {len(password_inputs)} password input field(s) on cleartext URL: {target_url}",
            "impact": (
                "Credential interception by network eavesdroppers or rogue Wi-Fi access points, "
                "leading to immediate account compromise."
            ),
            "remediation": "Enforce HTTPS with TLS 1.2+ on all authentication, registration, and password change endpoints.",
            "cwe_id": "CWE-319",
            "owasp_category": "A07:2021-Identification and Authentication Failures"
        })

    # 2. Insecure Form Action for Passwords
    for pwd_field in password_inputs:
        form = pwd_field.find_parent("form")
        if form:
            action = form.get("action", "").strip()
            if action.lower().startswith("http://"):
                findings.append({
                    "name": "Password Form Submits to Insecure HTTP Endpoint",
                    "severity": "Critical",
                    "category": "Broken Authentication",
                    "affected_url": target_url,
                    "description": (
                        "Although the current page may be rendered over HTTPS, the password form action explicitly "
                        f"submits user credentials to an unencrypted HTTP destination ('{action}')."
                    ),
                    "evidence": f"Form action destination: '{action}'",
                    "impact": "Credentials are transmitted unencrypted upon submission, enabling credential harvesting.",
                    "remediation": "Update the form action to point to an absolute HTTPS URL or a relative path.",
                    "cwe_id": "CWE-319",
                    "owasp_category": "A07:2021-Identification and Authentication Failures"
                })
                break

    # 3. HTTP Basic Authentication over Insecure Channel
    www_auth = response.headers.get("www-authenticate", "")
    if "basic" in www_auth.lower() and not is_https:
        findings.append({
            "name": "HTTP Basic Authentication Prompt Over Insecure Channel",
            "severity": "High",
            "category": "Broken Authentication",
            "affected_url": target_url,
            "description": (
                "The server requests HTTP Basic Authentication ('WWW-Authenticate: Basic') over plain HTTP. "
                "Basic authentication transmits Base64-encoded credentials, which are trivially decoded."
            ),
            "evidence": f"Header 'WWW-Authenticate: {www_auth}' served over {target_url}",
            "impact": "Trivial credential interception across any intermediary proxy or Wi-Fi router.",
            "remediation": "Enforce HTTPS before demanding HTTP Basic or Digest authentication, or adopt modern OAuth2/OIDC.",
            "cwe_id": "CWE-523",
            "owasp_category": "A07:2021-Identification and Authentication Failures"
        })

    # 4. Sensitive Login Page Cache Control
    if password_inputs:
        cache_control = response.headers.get("cache-control", "").lower()
        if "no-store" not in cache_control:
            findings.append({
                "name": "Authentication Form Cached Without 'no-store'",
                "severity": "Low",
                "category": "Broken Authentication",
                "affected_url": target_url,
                "description": (
                    "A page containing authentication input fields does not specify 'Cache-Control: no-store'. "
                    "Shared or intermediate caches may retain copies of sensitive authentication forms."
                ),
                "evidence": f"Cache-Control header value: '{response.headers.get('cache-control', 'Not set')}'",
                "impact": "Potential credential or session residue in shared browser or proxy caches.",
                "remediation": "Set 'Cache-Control: no-store, no-cache, must-revalidate' on authentication views.",
                "cwe_id": "CWE-524",
                "owasp_category": "A07:2021-Identification and Authentication Failures"
            })

    return findings
