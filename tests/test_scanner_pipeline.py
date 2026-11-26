"""
End-to-End Pipeline Tests for Scanner Engine Execution
"""

import pytest
import time
from unittest.mock import patch, MagicMock
import socket
from database import init_db, create_scan, get_scan, get_findings_by_scan
from scanner.engine import ScannerEngine
from reports.generator import generate_pdf_report


@patch("socket.getaddrinfo")
@patch("scanner.engine.check_ssl_tls")
@patch("requests.Session.get")
def test_scanner_pipeline_full_execution(mock_get, mock_ssl, mock_dns, tmp_path):
    # Set up isolated temp DB
    test_db = str(tmp_path / "test_pipeline.db")
    init_db(test_db)

    # Mock DNS resolution to public IP
    mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]

    # Mock SSL check findings
    mock_ssl.return_value = [{
        "name": "Missing Strict-Transport-Security",
        "severity": "Medium",
        "category": "SSL/TLS Security",
        "affected_url": "https://example.com",
        "description": "HSTS is absent.",
        "evidence": "No HSTS header",
        "impact": "SSL stripping vulnerability.",
        "remediation": "Add Strict-Transport-Security header.",
        "cwe_id": "CWE-319",
        "owasp_category": "A05:2021-Security Misconfiguration"
    }]

    # Mock HTTP response
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.headers = {
        "content-type": "text/html",
        "server": "Apache/2.4.41 (Ubuntu)"
    }
    mock_response.cookies = []
    mock_response.text = "<html><body><h1>Example Domain</h1></body></html>"
    mock_get.return_value = mock_response

    scanner = ScannerEngine()
    scan_id = create_scan("https://example.com", db_path=test_db)

    # Run scan synchronously for test
    with patch("database.db.Config.DATABASE", test_db):
        scanner._run_scan_pipeline(
            scan_id=scan_id,
            target_url="https://example.com",
            scan_mode="passive",
            user_id="USR-ADMIN-0001",
            allow_private=False
        )

    # Verify scan record in DB
    completed_scan = get_scan(scan_id, db_path=test_db)
    assert completed_scan is not None
    assert completed_scan["status"] == "completed"
    assert completed_scan["progress"] == 100
    assert completed_scan["total_findings"] > 0
    assert completed_scan["security_score"] < 100

    # Verify findings in DB
    findings = get_findings_by_scan(scan_id, db_path=test_db)
    assert len(findings) > 0

    # Test PDF generation from real scan results
    pdf_path = generate_pdf_report(completed_scan, findings)
    assert pdf_path.endswith(".pdf")
