"""
WEBFORTIFY - Safe SQL Injection (SQLi) Indicator Checker
Performs safe, non-destructive syntax probing on URL query parameters to detect raw database
error signatures (CWE-89) without altering or damaging database records.
"""

from typing import List, Dict, Any
import requests
import urllib.parse
import re


SQL_ERROR_PATTERNS = {
    "MySQL": [
        re.compile(r"You have an error in your SQL syntax", re.IGNORECASE),
        re.compile(r"mysql_fetch_array\(\)", re.IGNORECASE),
        re.compile(r"check the manual that corresponds to your MySQL server version", re.IGNORECASE),
        re.compile(r"MySqlClient\.", re.IGNORECASE)
    ],
    "PostgreSQL": [
        re.compile(r"PostgreSQL.*ERROR", re.IGNORECASE),
        re.compile(r"syntax error at or near", re.IGNORECASE),
        re.compile(r"pg_query\(\): Query failed", re.IGNORECASE)
    ],
    "SQLite": [
        re.compile(r"SQLite3::SQLException", re.IGNORECASE),
        re.compile(r"sqlite3\.OperationalError", re.IGNORECASE),
        re.compile(r"unrecognized token:", re.IGNORECASE),
        re.compile(r"near \".*\": syntax error", re.IGNORECASE)
    ],
    "Microsoft SQL Server": [
        re.compile(r"Driver.*SQL[\-\_\ ]*Server", re.IGNORECASE),
        re.compile(r"OLE DB.*Provider for SQL Server", re.IGNORECASE),
        re.compile(r"Unclosed quotation mark after the character string", re.IGNORECASE)
    ],
    "Oracle": [
        re.compile(r"ORA-[0-9]{4,5}", re.IGNORECASE),
        re.compile(r"Oracle error", re.IGNORECASE)
    ]
}


def check_sql_injection_indicators(
    target_url: str,
    session: requests.Session,
    timeout: int = 6
) -> List[Dict[str, Any]]:
    """
    Safely probes query parameters for unhandled database error disclosure.
    Sends a single safe quote character and inspects the response for DB error disclosures.
    """
    findings = []
    parsed = urllib.parse.urlparse(target_url)
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    if not query_params:
        return findings

    # Benign single apostrophe probe designed to trigger syntax validation without exploit payloads
    safe_probe = "'"

    for param_name in query_params.keys():
        test_params = dict(query_params)
        orig_val = test_params[param_name][0] if test_params[param_name] else ""
        test_params[param_name] = orig_val + safe_probe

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
            response_text = resp.text[:16384]  # Check first 16KB

            for db_engine, patterns in SQL_ERROR_PATTERNS.items():
                matched_pattern = None
                for pattern in patterns:
                    match = pattern.search(response_text)
                    if match:
                        matched_pattern = match.group(0)
                        break

                if matched_pattern:
                    findings.append({
                        "name": f"Potential SQL Injection Indicator ({db_engine} Database Error)",
                        "severity": "Critical",
                        "category": "SQL Injection (SQLi)",
                        "affected_url": probe_url,
                        "description": (
                            f"The query parameter '{param_name}' provoked an unhandled {db_engine} database error disclosure "
                            f"when tested with a benign syntax indicator ('{safe_probe}')."
                        ),
                        "evidence": (
                            f"Tested parameter: '{param_name}'. Server returned {db_engine} database error disclosure: "
                            f"'{matched_pattern}'. HTTP Status: {resp.status_code}."
                        ),
                        "impact": (
                            "Arbitrary database query execution, unauthorized data exfiltration, authentication bypass, "
                            "and potential underlying server compromise."
                        ),
                        "remediation": (
                            "Adopt parameterized queries (prepared statements) with bound parameters for all database interactions. "
                            "Disable verbose database error messages in production."
                        ),
                        "cwe_id": "CWE-89",
                        "owasp_category": "A03:2021-Injection"
                    })
                    break  # Found error for this parameter
        except Exception:
            pass

    return findings
