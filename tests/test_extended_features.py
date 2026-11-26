"""
WEBFORTIFY - Automated Tests for Extended Enterprise Features
Tests Target management, Security Audit Logs, SSE stream, Celery tasks, and ORM models.
"""

import pytest
import os
import json
from app import create_app
from config import Config
from database import (
    init_db,
    create_user,
    create_scan,
    create_target,
    get_targets_by_user,
    delete_target,
    log_audit_event,
    get_audit_logs_by_user
)
from workers.tasks import run_scan_task, scheduled_monitor_task


@pytest.fixture
def test_client(tmp_path):
    test_db = str(tmp_path / "test_extended.db")
    test_reports = str(tmp_path / "reports")

    class TestConfig(Config):
        TESTING = True
        DATABASE = test_db
        REPORTS_DIR = test_reports
        SECRET_KEY = "test-secret-key-extended"

    app = create_app(TestConfig)
    with app.test_client() as client:
        with app.app_context():
            init_db(test_db)
        yield client, test_db


def test_target_management_api(test_client):
    client, db_path = test_client

    # 1. Register test user
    reg_resp = client.post("/api/auth/register", json={
        "username": "target_analyst",
        "email": "target@webfortify.local",
        "password": "Password@123"
    })
    assert reg_resp.status_code == 201

    # 2. Add an authorized website target
    tgt_resp = client.post("/api/targets", json={
        "target_url": "https://example.com",
        "authorization_contact": "security@example.com"
    })
    assert tgt_resp.status_code == 201
    tgt_data = tgt_resp.get_json()
    assert tgt_data["success"] is True
    target_id = tgt_data["target"]["id"]

    # 3. List targets
    list_resp = client.get("/api/targets")
    assert list_resp.status_code == 200
    targets = list_resp.get_json()["targets"]
    assert len(targets) == 1
    assert targets[0]["hostname"] == "example.com"

    # 4. Delete target
    del_resp = client.delete(f"/api/target/{target_id}")
    assert del_resp.status_code == 200
    assert del_resp.get_json()["success"] is True

    # 5. Verify deleted
    list_resp2 = client.get("/api/targets")
    assert len(list_resp2.get_json()["targets"]) == 0


def test_audit_logs_tracking(test_client):
    client, db_path = test_client

    # Login
    login_resp = client.post("/api/auth/login", json={
        "identifier": "admin",
        "password": "Admin@12345"
    })
    assert login_resp.status_code == 200

    # Add manual audit event
    log_audit_event("USR-ADMIN-0001", "SECURITY_POLICY_UPDATE", "WAF", "Enforced strict rate limiting", "127.0.0.1", db_path)

    # Fetch audit logs via API
    resp = client.get("/api/audit-logs")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    logs = body["audit_logs"]
    assert len(logs) >= 1
    assert any(l["action"] == "SECURITY_POLICY_UPDATE" for l in logs)


def test_realtime_scan_stream_endpoint(test_client):
    client, db_path = test_client

    client.post("/api/auth/login", json={
        "identifier": "admin",
        "password": "Admin@12345"
    })

    # Create scan record
    scan_id = create_scan(
        target_url="https://example.com",
        scan_mode="basic",
        user_id="USR-ADMIN-0001",
        db_path=db_path
    )

    # Test SSE stream endpoint returns text/event-stream
    stream_resp = client.get(f"/api/scan/{scan_id}/stream")
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.headers["Content-Type"]


def test_celery_task_definitions():
    # Verify task functions can be called and loaded safely without errors
    assert callable(run_scan_task)
    assert callable(scheduled_monitor_task)
