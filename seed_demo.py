"""
WEBFORTIFY - Database Demo Seed Script
Populates initial sample audit records so the dashboard, charts, and PDF reports
immediately exhibit live telemetry on first launch.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from database import init_db, create_scan, add_finding, finish_scan
from reports.generator import generate_pdf_report
from database import get_scan, get_findings_by_scan

def seed_demo_data():
    init_db()

    # 1. First Scan: OWASP Juice Shop Benchmark
    scan_id1 = create_scan("https://demo.owasp-juice.shop")
    findings1 = [
        {
            "name": "Missing Content-Security-Policy (CSP) Header",
            "severity": "High",
            "category": "Security Misconfiguration",
            "affected_url": "https://demo.owasp-juice.shop/",
            "description": "The target does not deliver a 'Content-Security-Policy' header, elevating XSS impact.",
            "evidence": "Header 'Content-Security-Policy' absent in HTTP response.",
            "impact": "Unrestricted script execution context for cross-site scripting vulnerabilities.",
            "remediation": "Deliver a comprehensive CSP restricting script sources to 'self' and trusted CDNs.",
            "cwe_id": "CWE-1021",
            "owasp_category": "A05:2021-Security Misconfiguration"
        },
        {
            "name": "Missing Anti-Clickjacking Header (X-Frame-Options)",
            "severity": "Medium",
            "category": "Security Misconfiguration",
            "affected_url": "https://demo.owasp-juice.shop/",
            "description": "Page lacks X-Frame-Options header, allowing malicious framing.",
            "evidence": "No X-Frame-Options or frame-ancestors header observed.",
            "impact": "Clickjacking vulnerability; attackers can frame the application into transparent overlays.",
            "remediation": "Configure X-Frame-Options: DENY or SAMEORIGIN on all responses.",
            "cwe_id": "CWE-1021",
            "owasp_category": "A05:2021-Security Misconfiguration"
        },
        {
            "name": "Missing 'HttpOnly' Flag on Session Cookie",
            "severity": "Medium",
            "category": "Cookie Security",
            "affected_url": "https://demo.owasp-juice.shop/",
            "description": "Session identifier issued without the 'HttpOnly' security attribute.",
            "evidence": "Cookie 'token' set without HttpOnly directive.",
            "impact": "Session tokens can be accessed and exfiltrated via JavaScript during XSS attacks.",
            "remediation": "Append '; HttpOnly' to the Set-Cookie response header.",
            "cwe_id": "CWE-1004",
            "owasp_category": "A05:2021-Security Misconfiguration"
        },
        {
            "name": "Server Software Information Disclosure",
            "severity": "Low",
            "category": "Sensitive Information Exposure",
            "affected_url": "https://demo.owasp-juice.shop/",
            "description": "Server reveals underlying web framework banner.",
            "evidence": "Server: Express; X-Powered-By: Express",
            "impact": "Aids attacker fingerprinting and vulnerability research.",
            "remediation": "Suppress server banners using app.disable('x-powered-by').",
            "cwe_id": "CWE-200",
            "owasp_category": "A05:2021-Security Misconfiguration"
        }
    ]
    for f in findings1:
        add_finding(scan_id1, f)

    finish_scan(
        scan_id=scan_id1,
        security_score=71,
        security_grade="B",
        counts={"critical": 0, "high": 1, "medium": 2, "low": 1, "info": 0},
        duration=4.85,
        status="completed"
    )

    # 2. Second Scan: Example Domain Benchmark (Near Perfect)
    scan_id2 = create_scan("https://example.com")
    findings2 = [
        {
            "name": "Missing Referrer-Policy Header",
            "severity": "Low",
            "category": "Security Misconfiguration",
            "affected_url": "https://example.com/",
            "description": "Referrer-Policy header is absent.",
            "evidence": "No Referrer-Policy header observed.",
            "impact": "URL path tokens could leak in cross-origin HTTP Referer headers.",
            "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin.",
            "cwe_id": "CWE-200",
            "owasp_category": "A05:2021-Security Misconfiguration"
        }
    ]
    for f in findings2:
        add_finding(scan_id2, f)

    finish_scan(
        scan_id=scan_id2,
        security_score=97,
        security_grade="A+",
        counts={"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0},
        duration=2.10,
        status="completed"
    )

    # Generate initial PDF reports for seed scans
    for sid in [scan_id1, scan_id2]:
        scan_record = get_scan(sid)
        scan_findings = get_findings_by_scan(sid)
        generate_pdf_report(scan_record, scan_findings)

    print("Demo security audit data and PDF reports seeded successfully.")

if __name__ == "__main__":
    seed_demo_data()
