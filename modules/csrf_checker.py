"""
WEBFORTIFY - Cross-Site Request Forgery (CSRF) Protection Checker
Inspects HTML forms for state-changing methods (POST/PUT) and evaluates the presence of anti-CSRF tokens.
"""

from typing import List, Dict, Any
import requests
from bs4 import BeautifulSoup
import re


CSRF_TOKEN_PATTERNS = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|anti_forgery|anticsrf|security_token|form_token)",
    re.IGNORECASE
)


def check_csrf_protection(
    target_url: str,
    response: requests.Response
) -> List[Dict[str, Any]]:
    """
    Parses the target page HTML and inspects state-changing forms for anti-CSRF defenses.
    """
    findings = []
    content_type = response.headers.get("content-type", "").lower()

    # Only parse HTML pages
    if "text/html" not in content_type and not response.text.strip().startswith("<"):
        return findings

    soup = BeautifulSoup(response.text, "html.parser")
    forms = soup.find_all("form")

    if not forms:
        return findings

    unprotected_forms = []

    for index, form in enumerate(forms):
        method = form.get("method", "GET").upper()

        # CSRF applies primarily to state-changing methods (POST, PUT, DELETE)
        if method in ("POST", "PUT", "PATCH"):
            action = form.get("action", "") or "Current URL"

            # Search inputs for CSRF tokens
            has_csrf_token = False
            for inp in form.find_all(["input", "button"]):
                name = inp.get("name", "")
                inp_id = inp.get("id", "")
                inp_type = inp.get("type", "").lower()

                if CSRF_TOKEN_PATTERNS.search(name) or CSRF_TOKEN_PATTERNS.search(inp_id):
                    has_csrf_token = True
                    break

            if not has_csrf_token:
                unprotected_forms.append({
                    "form_index": index + 1,
                    "action": action,
                    "method": method,
                    "form_id": form.get("id", "N/A"),
                    "input_count": len(form.find_all("input"))
                })

    if unprotected_forms:
        evidence_lines = [
            f"Form #{f['form_index']}: Method={f['method']}, Action='{f['action']}', Form ID='{f['form_id']}'"
            for f in unprotected_forms[:3]
        ]
        if len(unprotected_forms) > 3:
            evidence_lines.append(f"...and {len(unprotected_forms) - 3} more unprotected form(s).")

        findings.append({
            "name": "State-Changing HTML Form Missing Anti-CSRF Token",
            "severity": "High",
            "category": "Cross-Site Request Forgery (CSRF)",
            "affected_url": target_url,
            "description": (
                f"Detected {len(unprotected_forms)} state-changing (POST) HTML form(s) lacking an anti-CSRF token "
                "(such as a hidden cryptographic token input or nonce)."
            ),
            "evidence": "; ".join(evidence_lines),
            "impact": (
                "An attacker can craft a malicious external webpage that automatically triggers unauthorized state changes "
                "(e.g. password updates, email changes, financial transfers) when visited by an authenticated user."
            ),
            "remediation": (
                "Implement unique, cryptographically random, per-session or per-request anti-CSRF tokens in all state-changing forms. "
                "Verify this token server-side upon submission. Additionally, ensure session cookies use 'SameSite=Lax' or 'SameSite=Strict'."
            ),
            "cwe_id": "CWE-352",
            "owasp_category": "A01:2021-Broken Access Control"
        })

    return findings
