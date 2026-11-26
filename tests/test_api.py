"""
Integration Tests for Flask Routes and API Endpoints in WEBFORTIFY GPT
"""

import pytest
import os
import tempfile
from app import create_app
from config import TestConfig
from database import init_db, create_scan, finish_scan, add_finding, create_user


@pytest.fixture
def client():
    # Use temporary database for tests
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    class CustomTestConfig(TestConfig):
        DATABASE = db_path
        TESTING = True
        SECRET_KEY = "test-secret-key"

    app = create_app(CustomTestConfig)
    app.config["TESTING"] = True

    with app.test_client() as client:
        with app.app_context():
            init_db(db_path)
        yield client

    if os.path.exists(db_path):
        os.remove(db_path)


def test_public_landing_and_auth_routes(client):
    """Verify landing page, login, and register load without authentication."""
    assert client.get("/").status_code == 200
    assert client.get("/login").status_code == 200
    assert client.get("/register").status_code == 200
    assert client.get("/about").status_code == 200


def test_unauthenticated_protected_routes(client):
    """Verify that accessing protected routes without login redirects to /login."""
    protected_views = ["/dashboard", "/scan", "/vulnerabilities", "/monitoring", "/assistant", "/history", "/reports", "/profile"]
    for route in protected_views:
        resp = client.get(route)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    # Protected APIs return 401
    resp_api = client.get("/api/stats")
    assert resp_api.status_code == 401


def test_user_authentication_flow(client):
    """Test login with default admin credentials and accessing dashboard."""
    # Test valid login
    login_resp = client.post("/api/auth/login", json={
        "identifier": "admin",
        "password": "Admin@12345"
    })
    assert login_resp.status_code == 200
    assert login_resp.get_json()["success"] is True

    # Now protected routes should load HTTP 200
    assert client.get("/dashboard").status_code == 200
    assert client.get("/scan").status_code == 200
    assert client.get("/vulnerabilities").status_code == 200
    assert client.get("/monitoring").status_code == 200
    assert client.get("/assistant").status_code == 200
    assert client.get("/history").status_code == 200
    assert client.get("/reports").status_code == 200
    assert client.get("/profile").status_code == 200


def test_api_ssrf_blocking(client):
    """Verify that scans against localhost or private IP are blocked with HTTP 400."""
    # Authenticate first
    client.post("/api/auth/login", json={"identifier": "admin", "password": "Admin@12345"})

    resp = client.post("/api/scan/start", json={"target_url": "http://127.0.0.1:8080"})
    assert resp.status_code == 400
    data = resp.get_json()
    assert data["success"] is False
    assert "SSRF" in data["error"]


def test_api_stats_and_analytics(client):
    """Verify stats and analytics return structured JSON."""
    client.post("/api/auth/login", json={"identifier": "admin", "password": "Admin@12345"})

    resp = client.get("/api/stats")
    assert resp.status_code == 200
    stats = resp.get_json()["stats"]
    assert "total_scans" in stats
    assert "average_security_score" in stats

    resp_ana = client.get("/api/analytics")
    assert resp_ana.status_code == 200
    ana = resp_ana.get_json()["data"]
    assert "severity_distribution" in ana
    assert "category_distribution" in ana


def test_assistant_chat_completion(client):
    """Verify WEBFORTIFY GPT Assistant endpoint provides structured answers."""
    client.post("/api/auth/login", json={"identifier": "admin", "password": "Admin@12345"})

    resp = client.post("/api/assistant/chat", json={
        "message": "Explain SQL Injection vulnerabilities and how to prevent them in Python."
    })
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert "SQL" in data["reply"]
    assert data["conversation_id"] is not None


def test_monitoring_and_schedules_api(client):
    """Verify creating and toggling recurring schedules."""
    client.post("/api/auth/login", json={"identifier": "admin", "password": "Admin@12345"})

    sched_resp = client.post("/api/schedules", json={
        "target_url": "https://example.com",
        "frequency": "weekly",
        "scan_mode": "basic"
    })
    assert sched_resp.status_code == 201
    sched_id = sched_resp.get_json()["schedule_id"]

    # Toggle schedule
    toggle_resp = client.post(f"/api/schedule/{sched_id}/toggle", json={"is_active": False})
    assert toggle_resp.status_code == 200
    assert toggle_resp.get_json()["is_active"] is False


def test_api_pdf_report_generation(client):
    """Verify generating and downloading a PDF report for a completed scan."""
    client.post("/api/auth/login", json={"identifier": "admin", "password": "Admin@12345"})

    # Seed a scan record linked to admin
    scan_id = create_scan("https://example.com", user_id="USR-ADMIN-0001")
    add_finding(scan_id, {
        "name": "Missing Content-Security-Policy",
        "severity": "High",
        "category": "Security Misconfiguration",
        "affected_url": "https://example.com",
        "description": "CSP is missing.",
        "evidence": "No CSP header",
        "impact": "XSS risk",
        "remediation": "Add CSP header"
    })
    finish_scan(
        scan_id=scan_id,
        security_score=85,
        security_grade="A",
        counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
        duration=2.1,
        status="completed"
    )

    pdf_resp = client.get(f"/api/report/{scan_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"

    # Test JSON and CSV exports
    json_resp = client.get(f"/api/report/{scan_id}/json")
    assert json_resp.status_code == 200
    assert "WEBFORTIFY GPT" in json_resp.get_data(as_text=True)

    csv_resp = client.get(f"/api/report/{scan_id}/csv")
    assert csv_resp.status_code == 200
    assert "Scan ID,Target URL" in csv_resp.get_data(as_text=True)
