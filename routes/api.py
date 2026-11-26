"""
WEBFORTIFY GPT - REST API Endpoints
Provides authenticated JSON API routes for scan lifecycle management, real-time stage polling,
AI assistant chat completions, security monitoring schedules, alerts, and PDF/data reports.
Strict user isolation enforced across all operations.
"""

from flask import Blueprint, request, jsonify, send_file, Response
import os
import logging

from modules.auth import login_required, get_current_user, login_user, logout_user
from database import (
    authenticate_user,
    create_user,
    create_scan,
    get_scan,
    get_all_scans,
    get_findings_by_scan,
    get_finding_by_id,
    get_all_findings,
    delete_scan,
    get_dashboard_stats,
    get_analytics_data,
    get_settings,
    save_setting,
    save_report_record,
    get_reports_by_user,
    create_schedule,
    get_schedules_by_user,
    toggle_schedule,
    delete_schedule,
    get_monitored_targets_summary,
    compare_scans,
    get_alerts_by_user,
    mark_alert_read,
    mark_all_alerts_read,
    create_conversation,
    get_conversations_by_user,
    get_conversation,
    get_chat_messages,
    delete_conversation,
    create_target,
    get_targets_by_user,
    delete_target,
    log_audit_event,
    get_audit_logs_by_user
)
import json
import queue
from modules.realtime import subscribe_scan_stream, unsubscribe_scan_stream
from scanner.validator import validate_target_url
from scanner.engine import active_scanner
from scanner.zap_client import zap_client
from modules.assistant import webfortify_assistant
from reports.generator import generate_pdf_report, export_scan_json, export_scan_csv

logger = logging.getLogger("webfortify.api")
api_bp = Blueprint("api", __name__, url_prefix="/api")


# ==========================================
# AUTHENTICATION APIS
# ==========================================

@api_bp.route("/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or request.form.to_dict()
    ident = data.get("identifier", "").strip()
    password = data.get("password", "")

    if not ident or not password:
        return jsonify({"success": False, "error": "Username/email and password are required."}), 400

    user = authenticate_user(ident, password)
    if not user:
        return jsonify({"success": False, "error": "Invalid credentials."}), 401

    login_user(user)
    return jsonify({"success": True, "user": user, "message": "Login successful."})


@api_bp.route("/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or request.form.to_dict()
    username = data.get("username", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")
    full_name = data.get("full_name", "").strip()
    company = data.get("company", "").strip()

    try:
        new_user = create_user(username, email, password, full_name, company)
        login_user(new_user)
        return jsonify({"success": True, "user": new_user, "message": "User registered successfully."}), 201
    except ValueError as ve:
        return jsonify({"success": False, "error": str(ve)}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Registration failed: {str(e)}"}), 500


@api_bp.route("/auth/logout", methods=["POST"])
def api_logout():
    logout_user()
    return jsonify({"success": True, "message": "Logged out successfully."})


@api_bp.route("/auth/me", methods=["GET"])
def api_auth_me():
    """Returns current authenticated user's profile from session, or 401."""
    user = get_current_user()
    if not user:
        return jsonify({"success": False, "error": "Not authenticated."}), 401
    return jsonify({"success": True, "user": user})


# ==========================================
# PROFILE & ACCOUNT MANAGEMENT APIS
# ==========================================

@api_bp.route("/profile", methods=["GET", "PUT"])
@login_required
def api_profile():
    """
    GET: Returns current user profile details.
    PUT: Updates profile fields (full_name, company, openai_api_key).
    """
    from database import update_user_profile, change_user_password, get_user_by_id
    user = get_current_user()

    if request.method == "GET":
        return jsonify({"success": True, "user": user})

    data = request.get_json(silent=True) or request.form.to_dict()
    action = data.get("action", "update_profile")

    if action == "change_password":
        old_pwd = data.get("old_password", "")
        new_pwd = data.get("new_password", "")
        confirm_pwd = data.get("confirm_password", "")

        if new_pwd != confirm_pwd:
            return jsonify({"success": False, "error": "New passwords do not match."}), 400

        success, msg = change_user_password(user["id"], old_pwd, new_pwd)
        if success:
            return jsonify({"success": True, "message": msg})
        else:
            return jsonify({"success": False, "error": msg}), 400

    # Default: update profile
    full_name = data.get("full_name", user.get("full_name", "")).strip()
    company = data.get("company", user.get("company", "")).strip()
    openai_key = data.get("openai_api_key")

    update_user_profile(user["id"], full_name, company, openai_key)
    updated_user = get_user_by_id(user["id"])
    # Update session
    from flask import session as flask_session
    flask_session["full_name"] = full_name or updated_user["username"]

    log_audit_event(user["id"], "PROFILE_UPDATED", "user_profile", "Profile details updated", request.remote_addr)
    return jsonify({"success": True, "user": updated_user, "message": "Profile updated successfully."})


# ==========================================
# REPORTS LIST API
# ==========================================

@api_bp.route("/reports", methods=["GET"])
@login_required
def api_list_reports():
    """Returns all generated PDF/CSV/JSON reports for current user."""
    user = get_current_user()
    limit = int(request.args.get("limit", 100))
    reports = get_reports_by_user(user["id"], limit=limit)
    return jsonify({"success": True, "count": len(reports), "reports": reports})


# ==========================================
# SCAN LIFECYCLE APIS
# ==========================================

@api_bp.route("/scan/start", methods=["POST"])
@login_required
def start_scan():
    """
    Initiates an asynchronous security assessment.
    Payload: {
        "target_url": "https://example.com",
        "scan_mode": "basic" | "advanced",
        "is_authorized": true
    }
    """
    user = get_current_user()
    data = request.get_json(silent=True) or request.form.to_dict()
    target_url = data.get("target_url", "").strip()
    scan_mode = data.get("scan_mode", "basic").lower()
    if scan_mode not in ("basic", "advanced", "passive"):
        scan_mode = "basic"

    # Verify authorization confirmation
    is_authorized = data.get("is_authorized")
    if is_authorized is not None and str(is_authorized).lower() in ("false", "0", "no"):
        return jsonify({
            "success": False,
            "error": "You must confirm that you have explicit authorization to scan this target."
        }), 403

    if not target_url:
        return jsonify({"success": False, "error": "Target website URL is required."}), 400

    # SSRF Settings
    system_settings = get_settings()
    allow_private = system_settings.get("allow_private", "false").lower() == "true"

    # Strict URL & SSRF Validation
    is_valid, normalized_url, err_msg = validate_target_url(target_url, allow_private=allow_private)
    if not is_valid:
        return jsonify({"success": False, "error": err_msg}), 400

    try:
        # Determine engine
        engine_name = "WEBFORTIFY Built-in Core Scanner"
        if scan_mode == "advanced":
            if zap_client.is_available():
                engine_name = f"OWASP ZAP API (v{zap_client.get_version() or 'Active'}) + WEBFORTIFY Advanced Engine"
            else:
                engine_name = "WEBFORTIFY Advanced Core Scanner (Full OWASP Top 10 Surface)"

        scan_id = create_scan(
            target_url=normalized_url,
            scan_mode=scan_mode,
            user_id=user["id"],
            scanner_engine=engine_name,
            is_authorized=1
        )

        started = active_scanner.start_scan_async(
            scan_id=scan_id,
            target_url=normalized_url,
            scan_mode=scan_mode,
            user_id=user["id"],
            allow_private=allow_private
        )
        if not started:
            return jsonify({"success": False, "error": "Scanner worker could not be started."}), 500

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "target_url": normalized_url,
            "scan_mode": scan_mode,
            "scanner_engine": engine_name,
            "status": "pending",
            "message": f"{scan_mode.capitalize()} security scan queued for {normalized_url}."
        }), 201

    except Exception as e:
        logger.error(f"Failed to start scan: {e}", exc_info=True)
        return jsonify({"success": False, "error": f"Internal scanner error: {str(e)}"}), 500


@api_bp.route("/scan/<scan_id>/cancel", methods=["POST"])
@login_required
def cancel_scan(scan_id):
    """Cancels an ongoing scan belonging to current user."""
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    cancelled = active_scanner.cancel_scan(scan_id)
    return jsonify({
        "success": True,
        "scan_id": scan_id,
        "message": "Scan cancellation signal sent." if cancelled else "Scan is not actively running."
    })


@api_bp.route("/scan/<scan_id>/status", methods=["GET"])
@login_required
def scan_status(scan_id):
    """Retrieves real-time progress, status, stage logs, and findings count for current user."""
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    findings = get_findings_by_scan(scan_id, user_id=user["id"])
    return jsonify({
        "success": True,
        "scan": scan,
        "findings_count": len(findings),
        "recent_findings": findings[-5:] if findings else []
    })


@api_bp.route("/scan/<scan_id>/stream", methods=["GET"])
@login_required
def scan_stream(scan_id):
    """
    Server-Sent Events (SSE) live progress stream for the scan.
    Yields JSON payloads of genuine scanner stage transitions and detected findings.
    """
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    q = subscribe_scan_stream(scan_id)

    def event_generator():
        # Emit current snapshot
        init_payload = {
            "scan_id": scan["id"],
            "progress": scan["progress"],
            "stage": scan["current_stage"],
            "status": scan["status"],
            "findings_count": scan["total_findings"]
        }
        yield f"data: {json.dumps(init_payload)}\n\n"

        if scan["status"] in ("completed", "failed", "stopped"):
            return

        try:
            for _ in range(300):  # Maximum 5 minute streaming window per connection
                try:
                    payload = q.get(timeout=1.0)
                    yield f"data: {json.dumps(payload)}\n\n"
                    if payload.get("status") in ("completed", "failed", "stopped") or payload.get("progress", 0) >= 100:
                        break
                except queue.Empty:
                    yield ": ping\n\n"
                    # Check database for status transition
                    cur = get_scan(scan_id, user_id=user["id"])
                    if cur and cur["status"] in ("completed", "failed", "stopped"):
                        done_p = {
                            "scan_id": cur["id"],
                            "progress": cur["progress"],
                            "stage": cur["current_stage"],
                            "status": cur["status"],
                            "findings_count": cur["total_findings"]
                        }
                        yield f"data: {json.dumps(done_p)}\n\n"
                        break
        finally:
            unsubscribe_scan_stream(scan_id, q)

    return Response(
        event_generator(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive"
        }
    )



@api_bp.route("/scan/<scan_id>/results", methods=["GET"])
@login_required
def scan_results(scan_id):
    """Retrieves full scan metadata and all detected vulnerability findings."""
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    findings = get_findings_by_scan(scan_id, user_id=user["id"])
    return jsonify({
        "success": True,
        "scan": scan,
        "findings": findings
    })


@api_bp.route("/scan/<scan_id>", methods=["DELETE"])
@login_required
def delete_scan_route(scan_id):
    """Deletes user's scan and associated findings."""
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    deleted = delete_scan(scan_id, user_id=user["id"])
    return jsonify({
        "success": deleted,
        "scan_id": scan_id,
        "message": "Scan and associated findings deleted successfully."
    })


@api_bp.route("/scans", methods=["GET"])
@login_required
def list_scans():
    """Returns paginated list of scans for current user."""
    user = get_current_user()
    limit = int(request.args.get("limit", 50))
    offset = int(request.args.get("offset", 0))
    scans = get_all_scans(user_id=user["id"], limit=limit, offset=offset)
    return jsonify({"success": True, "count": len(scans), "scans": scans})


# ==========================================
# FINDINGS APIS
# ==========================================

@api_bp.route("/findings", methods=["GET"])
@login_required
def list_findings():
    """Returns findings across all scans for current user with optional filtering."""
    user = get_current_user()
    category = request.args.get("category")
    severity = request.args.get("severity")
    finding_type = request.args.get("finding_type")
    limit = int(request.args.get("limit", 200))

    findings = get_all_findings(
        user_id=user["id"],
        category=category,
        severity=severity,
        finding_type=finding_type,
        limit=limit
    )
    return jsonify({"success": True, "count": len(findings), "findings": findings})


@api_bp.route("/finding/<int:finding_id>", methods=["GET"])
@login_required
def get_finding(finding_id):
    """Retrieves detailed vulnerability finding."""
    user = get_current_user()
    finding = get_finding_by_id(finding_id, user_id=user["id"])
    if not finding:
        return jsonify({"success": False, "error": "Finding not found."}), 404
    return jsonify({"success": True, "finding": finding})


# ==========================================
# METRICS & ANALYTICS APIS
# ==========================================

@api_bp.route("/stats", methods=["GET"])
@login_required
def dashboard_stats():
    """Returns live aggregated statistics for current user's dashboard."""
    user = get_current_user()
    stats = get_dashboard_stats(user_id=user["id"])
    return jsonify({"success": True, "stats": stats})


@api_bp.route("/analytics", methods=["GET"])
@login_required
def analytics_data():
    """Returns structured datasets for Chart.js graphics."""
    user = get_current_user()
    data = get_analytics_data(user_id=user["id"])
    return jsonify({"success": True, "data": data})


# ==========================================
# WEBFORTIFY GPT ASSISTANT APIS
# ==========================================

@api_bp.route("/assistant/conversations", methods=["GET", "POST"])
@login_required
def manage_conversations():
    user = get_current_user()
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form.to_dict()
        title = data.get("title", "New Security Assessment").strip()
        scan_id = data.get("scan_id")
        conv_id = create_conversation(user["id"], title=title, scan_id=scan_id)
        return jsonify({"success": True, "conversation_id": conv_id, "title": title}), 201

    conversations = get_conversations_by_user(user["id"])
    return jsonify({"success": True, "conversations": conversations})


@api_bp.route("/assistant/conversation/<conversation_id>", methods=["GET", "DELETE"])
@login_required
def conversation_detail(conversation_id):
    user = get_current_user()
    conv = get_conversation(conversation_id, user_id=user["id"])
    if not conv:
        return jsonify({"success": False, "error": "Conversation not found."}), 404

    if request.method == "DELETE":
        delete_conversation(conversation_id, user["id"])
        return jsonify({"success": True, "message": "Conversation deleted."})

    messages = get_chat_messages(conversation_id)
    return jsonify({"success": True, "conversation": conv, "messages": messages})


@api_bp.route("/assistant/chat", methods=["POST"])
@login_required
def assistant_chat():
    """
    Submits a user message to the integrated WEBFORTIFY GPT assistant.
    Payload: {
        "conversation_id": "...",
        "message": "...",
        "finding_id": 12, # optional
        "scan_id": "SCAN-..." # optional
    }
    """
    user = get_current_user()
    data = request.get_json(silent=True) or request.form.to_dict()
    user_message = data.get("message", "").strip()
    conversation_id = data.get("conversation_id")
    finding_id = data.get("finding_id")
    scan_id = data.get("scan_id")

    if not user_message:
        return jsonify({"success": False, "error": "Message content cannot be empty."}), 400

    # Create new conversation if not provided
    if not conversation_id:
        title = user_message[:40] + ("..." if len(user_message) > 40 else "")
        conversation_id = create_conversation(user["id"], title=title, scan_id=scan_id)

    # Verify conversation belongs to user
    conv = get_conversation(conversation_id, user_id=user["id"])
    if not conv:
        return jsonify({"success": False, "error": "Invalid conversation session."}), 404

    # Process message through WEBFORTIFY GPT Assistant
    result = webfortify_assistant.process_chat(
        conversation_id=conversation_id,
        user_message=user_message,
        user=user,
        finding_id=finding_id,
        scan_id=scan_id
    )

    return jsonify({
        "success": True,
        "conversation_id": conversation_id,
        "reply": result["content"],
        "source": result["source"]
    })


# ==========================================
# MONITORING & SCHEDULES APIS
# ==========================================

@api_bp.route("/monitoring/targets", methods=["GET"])
@login_required
def monitoring_targets():
    user = get_current_user()
    targets = get_monitored_targets_summary(user["id"])
    return jsonify({"success": True, "targets": targets})


@api_bp.route("/monitoring/compare", methods=["GET"])
@login_required
def compare_scans_route():
    user = get_current_user()
    scan1_id = request.args.get("scan1")
    scan2_id = request.args.get("scan2")

    if not scan1_id or not scan2_id:
        return jsonify({"success": False, "error": "Both scan1 and scan2 parameters are required."}), 400

    comparison = compare_scans(scan1_id, scan2_id, user_id=user["id"])
    if "error" in comparison:
        return jsonify({"success": False, "error": comparison["error"]}), 404

    return jsonify({"success": True, "comparison": comparison})


@api_bp.route("/schedules", methods=["GET", "POST"])
@login_required
def manage_schedules():
    user = get_current_user()
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form.to_dict()
        target_url = data.get("target_url", "").strip()
        scan_mode = data.get("scan_mode", "basic")
        frequency = data.get("frequency", "weekly")

        is_valid, norm_url, err = validate_target_url(target_url)
        if not is_valid:
            return jsonify({"success": False, "error": err}), 400

        sched_id = create_schedule(user["id"], norm_url, scan_mode, frequency)
        return jsonify({
            "success": True,
            "schedule_id": sched_id,
            "message": f"Automated recurring {frequency} scan scheduled for {norm_url}."
        }), 201

    schedules = get_schedules_by_user(user["id"])
    return jsonify({"success": True, "schedules": schedules})


@api_bp.route("/schedule/<schedule_id>/toggle", methods=["POST"])
@login_required
def toggle_schedule_route(schedule_id):
    user = get_current_user()
    data = request.get_json(silent=True) or request.form.to_dict()
    is_active = bool(data.get("is_active", True))

    updated = toggle_schedule(schedule_id, user["id"], is_active)
    if not updated:
        return jsonify({"success": False, "error": "Schedule not found."}), 404

    return jsonify({"success": True, "is_active": is_active, "message": "Schedule status updated."})


@api_bp.route("/schedule/<schedule_id>", methods=["DELETE"])
@login_required
def delete_schedule_route(schedule_id):
    user = get_current_user()
    deleted = delete_schedule(schedule_id, user["id"])
    if not deleted:
        return jsonify({"success": False, "error": "Schedule not found."}), 404

    return jsonify({"success": True, "message": "Schedule deleted successfully."})


# ==========================================
# SECURITY ALERTS APIS
# ==========================================

@api_bp.route("/alerts", methods=["GET"])
@login_required
def list_alerts():
    user = get_current_user()
    unread_only = request.args.get("unread") == "true"
    limit = int(request.args.get("limit", 50))
    alerts = get_alerts_by_user(user["id"], unread_only=unread_only, limit=limit)
    return jsonify({"success": True, "alerts": alerts})


@api_bp.route("/alert/<int:alert_id>/read", methods=["POST"])
@login_required
def read_alert(alert_id):
    user = get_current_user()
    marked = mark_alert_read(alert_id, user["id"])
    return jsonify({"success": marked})


@api_bp.route("/alerts/read-all", methods=["POST"])
@login_required
def read_all_alerts():
    user = get_current_user()
    mark_all_alerts_read(user["id"])
    return jsonify({"success": True, "message": "All alerts marked as read."})


# ==========================================
# REPORT DOWNLOADS & EXPORTS
# ==========================================

@api_bp.route("/report/<scan_id>/pdf", methods=["GET"])
@login_required
def download_pdf_report(scan_id):
    """Compiles and downloads a publication-grade PDF report for the scan."""
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    findings = get_findings_by_scan(scan_id, user_id=user["id"])
    try:
        pdf_path = generate_pdf_report(scan, findings)
        if not os.path.exists(pdf_path):
            return jsonify({"success": False, "error": "PDF generation failed."}), 500

        # Save report record
        save_report_record(user["id"], scan_id, f"WEBFORTIFY_{scan_id}_Report.pdf", pdf_path)

        download_name = f"WEBFORTIFY_GPT_{scan_id}_Report.pdf"
        return send_file(
            pdf_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=download_name
        )
    except Exception as e:
        logger.error(f"Error generating PDF report for {scan_id}: {e}", exc_info=True)
        return jsonify({"success": False, "error": f"Failed to generate PDF: {str(e)}"}), 500


@api_bp.route("/report/<scan_id>/json", methods=["GET"])
@login_required
def download_json_report(scan_id):
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    findings = get_findings_by_scan(scan_id, user_id=user["id"])
    json_data = export_scan_json(scan, findings)
    filename = f"WEBFORTIFY_GPT_{scan_id}.json"

    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@api_bp.route("/report/<scan_id>/csv", methods=["GET"])
@login_required
def download_csv_report(scan_id):
    user = get_current_user()
    scan = get_scan(scan_id, user_id=user["id"])
    if not scan:
        return jsonify({"success": False, "error": "Scan ID not found."}), 404

    findings = get_findings_by_scan(scan_id, user_id=user["id"])
    csv_data = export_scan_csv(scan, findings)
    filename = f"WEBFORTIFY_GPT_{scan_id}.csv"

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


# ==========================================
# OWASP ZAP STATUS API
# ==========================================

@api_bp.route("/zap/status", methods=["GET"])
@login_required
def zap_status():
    online = zap_client.is_available()
    version = zap_client.get_version() if online else None
    return jsonify({
        "success": True,
        "available": online,
        "version": version,
        "url": zap_client.base_url
    })


# ==========================================
# SYSTEM SETTINGS
# ==========================================

@api_bp.route("/settings", methods=["GET", "POST"])
@login_required
def manage_settings():
    user = get_current_user()
    if request.method == "POST":
        if user.get("role") != "administrator":
            return jsonify({"success": False, "error": "Administrative permissions required."}), 403

        data = request.get_json(silent=True) or request.form.to_dict()
        for k, v in data.items():
            save_setting(k, str(v))
        return jsonify({"success": True, "message": "System settings updated successfully."})

    settings = get_settings()
    return jsonify({"success": True, "settings": settings})


# ==========================================
# AUTHORIZED WEBSITE TARGETS
# ==========================================

@api_bp.route("/targets", methods=["GET", "POST"])
@login_required
def manage_targets():
    user = get_current_user()
    if request.method == "POST":
        data = request.get_json(silent=True) or request.form.to_dict()
        target_url = data.get("target_url", "").strip()
        auth_contact = data.get("authorization_contact", "").strip()

        is_valid, norm_url, err = validate_target_url(target_url)
        if not is_valid:
            return jsonify({"success": False, "error": err}), 400

        from urllib.parse import urlparse
        hostname = urlparse(norm_url).hostname or norm_url

        target = create_target(
            user_id=user["id"],
            target_url=norm_url,
            hostname=hostname,
            is_authorized=True,
            authorization_contact=auth_contact
        )
        log_audit_event(user["id"], "TARGET_REGISTERED", norm_url, "User registered authorized website target", request.remote_addr)
        return jsonify({"success": True, "target": target, "message": f"Target {norm_url} registered successfully."}), 201

    targets = get_targets_by_user(user["id"])
    return jsonify({"success": True, "targets": targets})


@api_bp.route("/target/<target_id>", methods=["DELETE"])
@login_required
def delete_target_route(target_id):
    user = get_current_user()
    deleted = delete_target(target_id, user["id"])
    if not deleted:
        return jsonify({"success": False, "error": "Target not found."}), 404

    log_audit_event(user["id"], "TARGET_DELETED", target_id, "User removed target domain", request.remote_addr)
    return jsonify({"success": True, "message": "Target deleted successfully."})


# ==========================================
# AUDIT LOGS
# ==========================================

@api_bp.route("/audit-logs", methods=["GET"])
@login_required
def list_audit_logs():
    user = get_current_user()
    limit = int(request.args.get("limit", 100))
    logs = get_audit_logs_by_user(user["id"], limit=limit)
    return jsonify({"success": True, "audit_logs": logs})

