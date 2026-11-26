"""
WEBFORTIFY - Security Headers & Misconfiguration Checker
Examines HTTP response headers for missing defensive security headers and information leakage.
"""

from typing import List, Dict, Any
import requests


def check_security_headers(
    target_url: str,
    response: requests.Response
) -> List[Dict[str, Any]]:
    """
    Evaluates HTTP response headers against OWASP Secure Headers guidelines.
    """
    findings = []
    headers = {k.lower(): v for k, v in response.headers.items()}
    is_https = target_url.lower().startswith("https://")

    # 1. HTTP Strict Transport Security (HSTS)
    if is_https:
        if "strict-transport-security" not in headers:
            findings.append({
                "name": "Missing HTTP Strict Transport Security (HSTS) Header",
                "severity": "Medium",
                "category": "Security Misconfiguration",
                "affected_url": target_url,
                "description": (
                    "The web application does not implement the 'Strict-Transport-Security' header. "
                    "HSTS instructs compliant web browsers to only interact with the application over secure HTTPS connections."
                ),
                "evidence": "Header 'Strict-Transport-Security' is absent in the server HTTP response.",
                "impact": (
                    "Users may be susceptible to SSL stripping and man-in-the-middle (MitM) attacks "
                    "when initial requests are submitted over unencrypted HTTP."
                ),
                "remediation": "Configure your web server to deliver: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                "cwe_id": "CWE-319",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })
        else:
            hsts_val = headers["strict-transport-security"]
            if "max-age" not in hsts_val:
                findings.append({
                    "name": "Improper HSTS Configuration (Missing max-age)",
                    "severity": "Low",
                    "category": "Security Misconfiguration",
                    "affected_url": target_url,
                    "description": "Strict-Transport-Security header is present but missing the mandatory 'max-age' directive.",
                    "evidence": f"Strict-Transport-Security: {hsts_val}",
                    "impact": "Browsers will ignore the malformed HSTS instruction.",
                    "remediation": "Specify a valid max-age in seconds, e.g., max-age=31536000.",
                    "cwe_id": "CWE-319",
                    "owasp_category": "A05:2021-Security Misconfiguration"
                })

    # 2. Content Security Policy (CSP)
    if "content-security-policy" not in headers:
        findings.append({
            "name": "Missing Content-Security-Policy (CSP) Header",
            "severity": "High",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The target does not deliver a 'Content-Security-Policy' header. CSP provides defense-in-depth "
                "by restricting sources of executable scripts, stylesheets, images, and other active resources."
            ),
            "evidence": "Header 'Content-Security-Policy' is absent in the server HTTP response.",
            "impact": (
                "Without CSP, the browser cannot distinguish malicious injected scripts from legitimate application code, "
                "significantly elevating the risk and severity of Cross-Site Scripting (XSS) and data exfiltration."
            ),
            "remediation": "Define a robust Content Security Policy such as: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
            "cwe_id": "CWE-1021",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })
    else:
        csp_val = headers["content-security-policy"]
        if "'unsafe-inline'" in csp_val or "'unsafe-eval'" in csp_val:
            findings.append({
                "name": "Weak Content-Security-Policy Directives Detected",
                "severity": "Medium",
                "category": "Security Misconfiguration",
                "affected_url": target_url,
                "description": "The Content-Security-Policy permits 'unsafe-inline' or 'unsafe-eval', weakening XSS defense.",
                "evidence": f"CSP Directive snippet: {csp_val[:120]}...",
                "impact": "Attackers can bypass script restrictions if an injection vector exists.",
                "remediation": "Remove 'unsafe-inline' and 'unsafe-eval'. Use cryptographic nonces or SHA hashes for legitimate inline scripts.",
                "cwe_id": "CWE-1021",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })

    # 3. X-Frame-Options (Clickjacking Protection)
    if "x-frame-options" not in headers and "content-security-policy" not in headers:
        findings.append({
            "name": "Missing Anti-Clickjacking Header (X-Frame-Options)",
            "severity": "Medium",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The application does not include an 'X-Frame-Options' header and lacks a 'frame-ancestors' CSP directive. "
                "This allows external malicious sites to embed this page inside transparent IFrames."
            ),
            "evidence": "Neither 'X-Frame-Options' nor 'Content-Security-Policy: frame-ancestors' header was found.",
            "impact": (
                "Clickjacking attacks: attackers can trick authenticated users into clicking invisible buttons, "
                "leading to unintended account actions, credential submission, or transactions."
            ),
            "remediation": "Add the HTTP header: X-Frame-Options: DENY or SAMEORIGIN.",
            "cwe_id": "CWE-1021",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })

    # 4. X-Content-Type-Options (MIME-Sniffing Protection)
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({
            "name": "Missing X-Content-Type-Options Header",
            "severity": "Low",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The 'X-Content-Type-Options: nosniff' header is missing. This header prevents browsers from "
                "MIME-type sniffing away from the declared Content-Type header."
            ),
            "evidence": f"X-Content-Type-Options present value: '{headers.get('x-content-type-options', 'None')}'",
            "impact": (
                "Non-executable files (e.g. user-uploaded images or text) containing embedded code may be executed "
                "by browsers as JavaScript or HTML."
            ),
            "remediation": "Add the HTTP header: X-Content-Type-Options: nosniff",
            "cwe_id": "CWE-79",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })

    # 5. Referrer-Policy
    if "referrer-policy" not in headers:
        findings.append({
            "name": "Missing Referrer-Policy Header",
            "severity": "Low",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The application does not specify a Referrer-Policy header to control how much referrer information "
                "(like sensitive query tokens in URLs) is included with requests."
            ),
            "evidence": "Header 'Referrer-Policy' is absent in the server HTTP response.",
            "impact": "Sensitive path information or query parameters may leak to external third-party domains.",
            "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            "cwe_id": "CWE-200",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })

    # 6. Permissions-Policy
    if "permissions-policy" not in headers and "feature-policy" not in headers:
        findings.append({
            "name": "Missing Permissions-Policy Header",
            "severity": "Low",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The Permissions-Policy header is not configured. This header allows a site to restrict which "
                "browser APIs and hardware features (camera, microphone, geolocation) can be activated."
            ),
            "evidence": "Permissions-Policy header is absent.",
            "impact": "Embedded third-party scripts or frames can access sensitive browser hardware APIs if granted permission.",
            "remediation": "Configure Permissions-Policy: camera=(), microphone=(), geolocation=()",
            "cwe_id": "CWE-16",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })

    # 7. Server Information Disclosure (Banner Leakage)
    leaked_headers = []
    for h in ["server", "x-powered-by", "x-aspnet-version", "x-generator"]:
        if h in headers:
            leaked_headers.append(f"{h}: {headers[h]}")

    if leaked_headers:
        findings.append({
            "name": "Server Software Information Disclosure",
            "severity": "Low",
            "category": "Sensitive Information Exposure",
            "affected_url": target_url,
            "description": (
                "The server response headers reveal underlying software architecture, web server daemon, "
                "or backend framework versions."
            ),
            "evidence": "Disclosed header banners: " + "; ".join(leaked_headers),
            "impact": (
                "Facilitates attacker reconnaissance. Attackers can look up known CVEs and tailored exploits "
                "matching the exact disclosed versions."
            ),
            "remediation": "Configure web server (e.g. ServerTokens Prod, expose_php = Off) to suppress software banners.",
            "cwe_id": "CWE-200",
            "owasp_category": "A05:2021-Security Misconfiguration"
        })

    # 8. CORS Wildcard Check
    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        findings.append({
            "name": "Overly Permissive CORS Policy (Wildcard Access)",
            "severity": "Medium",
            "category": "Security Misconfiguration",
            "affected_url": target_url,
            "description": (
                "The application returns 'Access-Control-Allow-Origin: *', allowing any arbitrary origin "
                "to perform cross-origin read requests."
            ),
            "evidence": f"Access-Control-Allow-Origin: {acao}",
            "impact": "Untrusted websites can read sensitive API responses on behalf of users if authenticated via ambient IP or non-cookie mechanisms.",
            "remediation": "Explicitly whitelist authorized domain origins instead of using the wildcard '*'.",
            "cwe_id": "CWE-942",
            "owasp_category": "A01:2021-Broken Access Control"
        })

    return findings
