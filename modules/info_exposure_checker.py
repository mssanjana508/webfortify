"""
WEBFORTIFY - Sensitive Information Exposure & Directory Listing Auditor
Inspects robots.txt, security.txt, directory listing signatures, and tests a strict predefined allowlist
of sensitive paths using safe, non-destructive status checks without storing or downloading private data.
"""

from typing import List, Dict, Any
import requests
import urllib.parse
import re
from config import Config


DIRECTORY_LISTING_SIGNATURES = [
    re.compile(r"<title>Index of /", re.IGNORECASE),
    re.compile(r"<h1>Index of /", re.IGNORECASE),
    re.compile(r"Directory Listing for", re.IGNORECASE),
    re.compile(r"<pre>.*<a href=.*Last modified.*Size.*</pre>", re.IGNORECASE | re.DOTALL),
    re.compile(r"Apache/.* Server at .* Port", re.IGNORECASE)
]


def check_information_exposure(
    target_url: str,
    session: requests.Session,
    timeout: int = 6
) -> List[Dict[str, Any]]:
    """
    Performs safe passive and non-destructive checks for information disclosure and exposed sensitive files.
    """
    findings = []
    parsed = urllib.parse.urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    # 1. Check Directory Listing on Current Target
    try:
        resp = session.get(target_url, timeout=timeout, allow_redirects=False)
        body = resp.text[:4096]
        for pattern in DIRECTORY_LISTING_SIGNATURES:
            if pattern.search(body):
                findings.append({
                    "name": "Directory Listing Enabled (Information Disclosure)",
                    "severity": "Medium",
                    "category": "Sensitive Information Exposure",
                    "affected_url": target_url,
                    "description": (
                        "The web server has directory browsing/listing enabled. "
                        "When an index file is absent, the web server lists directory contents publicly."
                    ),
                    "evidence": "Response body matched standard directory listing signatures (e.g. 'Index of /').",
                    "impact": "Attackers can browse the directory tree, discover unlinked backup files, scripts, or sensitive uploads.",
                    "remediation": "Disable directory indexing in your web server configuration (e.g. Apache: 'Options -Indexes', Nginx: 'autoindex off;').",
                    "cwe_id": "CWE-548",
                    "owasp_category": "A05:2021-Security Misconfiguration"
                })
                break
    except Exception:
        pass

    # 2. Check robots.txt for Sensitive Disallow Paths
    robots_url = f"{base_url}/robots.txt"
    try:
        robots_resp = session.get(robots_url, timeout=timeout, allow_redirects=False)
        if robots_resp.status_code == 200 and "text" in robots_resp.headers.get("content-type", "").lower():
            lines = robots_resp.text.splitlines()
            disallowed_sensitive = []
            sensitive_keywords = ["admin", "secret", "private", "backup", "db", "internal", "config", "staging"]

            for line in lines:
                line_clean = line.strip().lower()
                if line_clean.startswith("disallow:"):
                    path = line_clean.split(":", 1)[1].strip()
                    for kw in sensitive_keywords:
                        if kw in path:
                            disallowed_sensitive.append(path)
                            break

            if disallowed_sensitive:
                findings.append({
                    "name": "Sensitive Paths Disclosed in robots.txt",
                    "severity": "Low",
                    "category": "Sensitive Information Exposure",
                    "affected_url": robots_url,
                    "description": (
                        "The robots.txt file reveals potentially sensitive or administrative paths via 'Disallow' directives. "
                        "While intended for polite search crawlers, attackers actively read robots.txt to discover hidden routes."
                    ),
                    "evidence": "Disclosed sensitive paths: " + ", ".join(list(set(disallowed_sensitive))[:5]),
                    "impact": "Aids attacker reconnaissance by revealing administrative panels, internal tools, or backup folders.",
                    "remediation": "Do not rely on robots.txt for access control. Enforce strict authentication on sensitive administrative endpoints.",
                    "cwe_id": "CWE-200",
                    "owasp_category": "A05:2021-Security Misconfiguration"
                })
    except Exception:
        pass

    # 3. Check for security.txt (Informational / Defensive standard)
    sec_url = f"{base_url}/.well-known/security.txt"
    try:
        sec_resp = session.get(sec_url, timeout=timeout, allow_redirects=False)
        if sec_resp.status_code != 200:
            findings.append({
                "name": "Missing security.txt File (RFC 9116)",
                "severity": "Info",
                "category": "Security Misconfiguration",
                "affected_url": sec_url,
                "description": (
                    "The application does not provide a standard security.txt file (RFC 9116) at '/.well-known/security.txt'. "
                    "This file helps ethical security researchers report vulnerabilities responsibly."
                ),
                "evidence": f"HTTP GET {sec_url} returned status code {sec_resp.status_code}",
                "impact": "Security researchers may lack a clear, designated channel to report zero-day vulnerabilities.",
                "remediation": "Create a /.well-known/security.txt file defining Contact: mailto:security@example.com and Expires date.",
                "cwe_id": "CWE-16",
                "owasp_category": "A05:2021-Security Misconfiguration"
            })
    except Exception:
        pass

    # 4. Safe Predefined Sensitive Files Allowlist Check (Non-destructive HEAD/GET, Never downloads data)
    test_paths = [
        (".git/HEAD", "Git Repository Metadata Exposure", "Critical", "ref: refs/"),
        (".env", "Environment Secrets / Configuration File Exposed", "Critical", "DB_"),
        ("phpinfo.php", "PHP Information Disclosure Page Exposed", "Medium", "PHP Version")
    ]

    for rel_path, title, sev, indicator in test_paths:
        test_url = f"{base_url}/{rel_path}"
        try:
            # First send a HEAD request to check status
            head_resp = session.head(test_url, timeout=timeout, allow_redirects=False)
            if head_resp.status_code == 200:
                # Read at most 128 bytes to confirm signature without downloading data
                get_resp = session.get(test_url, timeout=timeout, stream=True, allow_redirects=False)
                sample = get_resp.raw.read(128).decode("utf-8", errors="ignore")

                if indicator in sample or (rel_path == ".git/HEAD" and "ref:" in sample):
                    findings.append({
                        "name": title,
                        "severity": sev,
                        "category": "Sensitive Information Exposure",
                        "affected_url": test_url,
                        "description": (
                            f"The sensitive endpoint '{rel_path}' is publicly accessible without authentication. "
                            "This discloses internal source control or deployment configuration."
                        ),
                        "evidence": f"HTTP 200 OK. Verification fingerprint matched indicator '{indicator}'. No private payload downloaded.",
                        "impact": (
                            "Critical data exposure. Attackers could extract credentials, API keys, database connections, "
                            "or reconstructed application source code."
                        ),
                        "remediation": f"Block public access to '{rel_path}' in the web server configuration or remove unneeded files.",
                        "cwe_id": "CWE-538",
                        "owasp_category": "A01:2021-Broken Access Control"
                    })
        except Exception:
            pass

    return findings
