"""
WEBFORTIFY - Cross-Site Scripting (XSS) Reflection Checker
Safely tests query parameters for unencoded reflection using harmless, benign canary tokens
without executing malicious code or injecting dangerous script payloads.
"""

from typing import List, Dict, Any
import requests
import urllib.parse
import uuid
import html


def check_xss_reflection(
    target_url: str,
    session: requests.Session,
    timeout: int = 6
) -> List[Dict[str, Any]]:
    """
    Safely tests parameters for unencoded reflection.
    Uses benign canary tokens: e.g. 'wbfy7x9<test>q1' to observe if special HTML characters
    are escaped as &lt;test&gt; or reflected raw.
    """
    findings = []
    parsed = urllib.parse.urlparse(target_url)
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    if not query_params:
        return findings

    token_suffix = uuid.uuid4().hex[:6]
    # Benign canary with safe non-executable markup delimiters
    canary = f"wbfy_{token_suffix}"
    probe_payload = f"<b>{canary}</b>"

    for param_name in query_params.keys():
        test_params = dict(query_params)
        test_params[param_name] = probe_payload

        new_query = urllib.parse.urlencode(test_params, doseq=True)
        probe_url = urllib.parse.urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            ""
        ))

        try:
            resp = session.get(probe_url, timeout=timeout, allow_redirects=False)
            body = resp.text

            # Check if harmless canary is present
            if canary in body:
                # Check whether the markup tags were reflected unencoded
                if probe_payload in body:
                    findings.append({
                        "name": "Reflected Cross-Site Scripting (XSS) Input Reflection",
                        "severity": "High",
                        "category": "Cross-Site Scripting (XSS)",
                        "affected_url": probe_url,
                        "description": (
                            f"The query parameter '{param_name}' reflects user-supplied HTML metacharacters "
                            f"(such as '<' and '>') into the HTTP response body without proper context-aware HTML entity encoding."
                        ),
                        "evidence": (
                            f"Benign test probe '{probe_payload}' was reflected verbatim in the response body. "
                            f"Parameter: '{param_name}'."
                        ),
                        "impact": (
                            "Client-side script execution in victim browser context, session hijacking, "
                            "phishing overlay attacks, and unauthorized DOM actions."
                        ),
                        "remediation": (
                            "Implement strict context-aware output encoding (e.g. HTML entity encoding &lt;, &gt;, &quot;) "
                            "before rendering user input in HTML. Apply a robust Content Security Policy (CSP)."
                        ),
                        "cwe_id": "CWE-79",
                        "owasp_category": "A03:2021-Injection"
                    })
                elif html.escape(probe_payload) in body:
                    # Input is reflected, but safely escaped
                    findings.append({
                        "name": "Input Reflection With HTML Entity Encoding (Safe)",
                        "severity": "Info",
                        "category": "Cross-Site Scripting (XSS)",
                        "affected_url": probe_url,
                        "description": (
                            f"Parameter '{param_name}' reflects into the response body, but special characters are properly "
                            f"encoded as '{html.escape(probe_payload)}'."
                        ),
                        "evidence": f"Reflected encoded string verified: '{html.escape(probe_payload)}'.",
                        "impact": "None. Input sanitization is functioning as expected for this parameter.",
                        "remediation": "Continue maintaining context-aware output encoding across all templates.",
                        "cwe_id": "CWE-79",
                        "owasp_category": "A03:2021-Injection"
                    })
        except Exception:
            pass

    return findings
