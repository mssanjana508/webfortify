"""
WEBFORTIFY - SSL/TLS Configuration & Certificate Security Auditor
Examines TLS protocol version, certificate validity, expiration, and hostname validation.
"""

import ssl
import socket
import datetime
import urllib.parse
from typing import List, Dict, Any


def check_ssl_tls(target_url: str, timeout: int = 8) -> List[Dict[str, Any]]:
    """
    Connects to the target host on port 443 via TLS and inspects certificate metadata.
    """
    findings = []
    parsed = urllib.parse.urlparse(target_url)
    hostname = parsed.hostname

    if not hostname:
        return findings

    is_https = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if is_https else 80)

    # 1. Plain HTTP Check (Lack of Encryption)
    if not is_https:
        findings.append({
            "name": "Unencrypted HTTP Transmission Detected",
            "severity": "High",
            "category": "SSL/TLS Security",
            "affected_url": target_url,
            "description": (
                "The target URL communicates over unencrypted cleartext HTTP. "
                "Network traffic, including session cookies, headers, and form submissions, is unencrypted."
            ),
            "evidence": f"Target scheme: http:// on port {port}",
            "impact": (
                "Passive eavesdropping and Active Man-in-the-Middle (MitM) attacks. "
                "Attackers on public Wi-Fi or transit networks can intercept and alter web traffic."
            ),
            "remediation": "Migrate the application to HTTPS with a valid TLS certificate and enforce HTTP-to-HTTPS 301 redirection.",
            "cwe_id": "CWE-319",
            "owasp_category": "A02:2021-Cryptographic Failures"
        })
        # Try probing HTTPS on port 443 to see if TLS is supported but unenforced
        port = 443

    # Inspect TLS connection
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()

                # Check TLS Version
                if tls_version in ("TLSv1", "TLSv1.1"):
                    findings.append({
                        "name": f"Deprecated TLS Protocol ({tls_version}) In Use",
                        "severity": "High",
                        "category": "SSL/TLS Security",
                        "affected_url": target_url,
                        "description": (
                            f"The server negotiated {tls_version}. TLS 1.0 and 1.1 are officially deprecated by RFC 8996 "
                            "and contain known vulnerabilities (e.g. BEAST, POODLE)."
                        ),
                        "evidence": f"Negotiated Protocol: {tls_version}; Cipher: {cipher[0] if cipher else 'Unknown'}",
                        "impact": "Cryptographic downgrade attacks and eavesdropping.",
                        "remediation": "Disable TLS 1.0 and 1.1 on your reverse proxy or web server. Enforce TLS 1.2 and TLS 1.3 only.",
                        "cwe_id": "CWE-326",
                        "owasp_category": "A02:2021-Cryptographic Failures"
                    })

                # Check Certificate Expiration
                if cert and "notAfter" in cert:
                    # e.g. 'Nov 12 12:00:00 2026 GMT'
                    expire_str = cert["notAfter"]
                    try:
                        expire_date = datetime.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                        now_utc = datetime.datetime.now(datetime.timezone.utc)
                        days_left = (expire_date - now_utc).days

                        if days_left < 0:
                            findings.append({
                                "name": "Expired SSL/TLS Certificate",
                                "severity": "Critical",
                                "category": "SSL/TLS Security",
                                "affected_url": target_url,
                                "description": f"The SSL/TLS certificate for '{hostname}' expired on {expire_str}.",
                                "evidence": f"Expiration Date: {expire_str} ({abs(days_left)} days overdue)",
                                "impact": "Browsers display security warnings, terminating user sessions and destroying consumer trust.",
                                "remediation": "Renew the SSL/TLS certificate immediately using a certified Certificate Authority (e.g. Let's Encrypt).",
                                "cwe_id": "CWE-298",
                                "owasp_category": "A02:2021-Cryptographic Failures"
                            })
                        elif days_left < 30:
                            findings.append({
                                "name": "SSL/TLS Certificate Expiring Soon",
                                "severity": "Medium",
                                "category": "SSL/TLS Security",
                                "affected_url": target_url,
                                "description": f"The SSL/TLS certificate will expire within {days_left} day(s).",
                                "evidence": f"Expiration Date: {expire_str} (Remaining: {days_left} days)",
                                "impact": "Impending service outage and browser security warning screens if renewal is neglected.",
                                "remediation": "Schedule automated renewal for the certificate.",
                                "cwe_id": "CWE-298",
                                "owasp_category": "A02:2021-Cryptographic Failures"
                            })
                    except Exception:
                        pass

    except ssl.SSLCertVerificationError as e:
        findings.append({
            "name": "SSL/TLS Certificate Verification Failed",
            "severity": "High",
            "category": "SSL/TLS Security",
            "affected_url": target_url,
            "description": f"The TLS certificate verification failed: {e.verify_message}",
            "evidence": f"SSL Verify Error: {str(e)}",
            "impact": "Browser trust alerts; users will be warned against connecting due to risk of Man-in-the-Middle attacks.",
            "remediation": "Ensure the full CA certificate chain is properly installed and that the common name or SAN matches the domain.",
            "cwe_id": "CWE-295",
            "owasp_category": "A02:2021-Cryptographic Failures"
        })
    except (socket.error, socket.timeout, ssl.SSLError) as e:
        if is_https:
            findings.append({
                "name": "SSL/TLS Handshake Failure",
                "severity": "Medium",
                "category": "SSL/TLS Security",
                "affected_url": target_url,
                "description": f"Unable to establish a successful TLS handshake with port {port}.",
                "evidence": f"Socket/SSL Error: {str(e)}",
                "impact": "Users might experience intermittent or failing secure connections.",
                "remediation": "Inspect web server SSL virtual host and cipher configuration.",
                "cwe_id": "CWE-326",
                "owasp_category": "A02:2021-Cryptographic Failures"
            })

    return findings
