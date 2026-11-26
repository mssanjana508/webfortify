"""
Comprehensive End-to-End Live Workflow Test for WEBFORTIFY GPT
Tests registration, authentication, scanning pipeline, AI assistant explanation,
monitoring comparison, and PDF report downloads.
"""

import pytest
import os
import tempfile
from unittest.mock import patch, MagicMock
from app import create_app
from config import TestConfig
from database import init_db, get_scan, get_findings_by_scan, create_schedule, compare_scans


import socket

@pytest.fixture
def live_app_client():
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    class CustomLiveConfig(TestConfig):
        DATABASE = db_path
        TESTING = True
        SECRET_KEY = "live-flow-test-key"

    app = create_app(CustomLiveConfig)

    with app.test_client() as client:
        with app.app_context():
            init_db(db_path)
        yield client, db_path

    if os.path.exists(db_path):
        os.remove(db_path)


@patch("socket.getaddrinfo")
@patch("scanner.engine.check_ssl_tls")
@patch("requests.Session.get")
def test_complete_platform_lifecycle(mock_get, mock_ssl, mock_dns, live_app_client):
    client, db_path = live_app_client

    # Mock DNS resolution
    mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]

    # 1. Register a new security analyst
    reg_resp = client.post("/api/auth/register", json={
        "username": "sec_analyst_1",
        "email": "analyst1@defense.corp",
        "password": "Password@123",
        "full_name": "Senior Security Engineer",
        "company": "Cyber Defense Operations"
    })
    assert reg_resp.status_code == 201
    user_data = reg_resp.get_json()["user"]
    user_id = user_data["id"]

    # 2. Mock target web response for scan
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {
        "content-type": "text/html",
        "server": "Apache/2.4.52 (Ubuntu)"
        # Missing HSTS, missing CSP, missing X-Frame-Options
    }
    mock_resp.cookies = []
    mock_resp.text = "<html><head><title>Secure Target</title></head><body><h1>Enterprise Portal</h1></body></html>"
    mock_get.return_value = mock_resp

    mock_ssl.return_value = [{
        "name": "Missing Strict-Transport-Security Header",
        "severity": "Medium",
        "category": "SSL/TLS Security",
        "affected_url": "https://example.com",
        "description": "HSTS header is missing.",
        "evidence": "Strict-Transport-Security absent",
        "impact": "SSL stripping attack risk.",
        "remediation": "Add Strict-Transport-Security: max-age=31536000",
        "cwe_id": "CWE-319",
        "owasp_category": "A05:2021-Security Misconfiguration"
    }]

    # 3. Launch Basic Security Scan
    scan_start_resp = client.post("/api/scan/start", json={
        "target_url": "https://example.com",
        "scan_mode": "basic",
        "is_authorized": True
    })
    assert scan_start_resp.status_code == 201
    scan_id = scan_start_resp.get_json()["scan_id"]

    # 4. Wait for background scan thread to finish
    import time
    for _ in range(30):
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        scan_status_data = status_resp.get_json()["scan"]
        if scan_status_data["status"] in ("completed", "failed"):
            break
        time.sleep(0.2)

    completed_scan = get_scan(scan_id, user_id=user_id, db_path=db_path)
    assert completed_scan is not None
    assert completed_scan["status"] == "completed"
    assert completed_scan["progress"] == 100
    assert completed_scan["total_findings"] > 0

    findings = get_findings_by_scan(scan_id, user_id=user_id, db_path=db_path)
    assert len(findings) > 0
    first_finding_id = findings[0]["id"]

    # 5. Ask WEBFORTIFY GPT Assistant to explain the finding
    chat_resp = client.post("/api/assistant/chat", json={
        "message": "Explain this vulnerability in detail and give me configuration fixes.",
        "finding_id": first_finding_id,
        "scan_id": scan_id
    })
    assert chat_resp.status_code == 200
    chat_data = chat_resp.get_json()
    assert chat_data["success"] is True
    assert len(chat_data["reply"]) > 50

    # 6. Verify PDF Report Download
    pdf_resp = client.get(f"/api/report/{scan_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert len(pdf_resp.data) > 1000  # valid PDF binary

    # 7. Verify JSON and CSV Report Data Exports
    json_resp = client.get(f"/api/report/{scan_id}/json")
    assert json_resp.status_code == 200
    assert "findings" in json_resp.get_json()

    csv_resp = client.get(f"/api/report/{scan_id}/csv")
    assert csv_resp.status_code == 200
    assert scan_id in csv_resp.get_data(as_text=True)

    # 8. Test Monitoring Schedules and Targets Summary
    sched_id = create_schedule(user_id, "https://example.com", "basic", "weekly", db_path=db_path)
    assert sched_id.startswith("SCHED-")

    targets_resp = client.get("/api/monitoring/targets")
    assert targets_resp.status_code == 200
    targets = targets_resp.get_json()["targets"]
    assert len(targets) > 0
    assert "https://example.com" in targets[0]["target_url"]
