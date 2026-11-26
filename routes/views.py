"""
WEBFORTIFY GPT - UI Page View Routes
Renders Jinja2 HTML templates for the landing page, authentication, and the 9 core platform modules:
1. Dashboard (/dashboard)
2. Website Scanner (/scan)
3. Vulnerability Analysis (/vulnerabilities)
4. Security Monitoring (/monitoring)
5. WEBFORTIFY GPT Assistant (/assistant)
6. Scan History (/history)
7. Reports (/reports)
8. Profile & Account (/profile)
9. Logout (/logout)
"""

from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from modules.auth import login_required, get_current_user, login_user, logout_user
from database import (
    authenticate_user,
    create_user,
    get_user_by_id,
    update_user_profile,
    change_user_password,
    get_dashboard_stats,
    get_all_scans,
    get_scan,
    get_findings_by_scan,
    get_finding_by_id,
    get_all_findings,
    get_reports_by_user,
    get_schedules_by_user,
    get_alerts_by_user,
    get_conversations_by_user,
    get_conversation,
    get_chat_messages,
    get_monitored_targets_summary,
    compare_scans,
    get_settings
)
from scanner.zap_client import zap_client

views_bp = Blueprint("views", __name__)


# ==========================================
# LANDING PAGE & AUTHENTICATION
# ==========================================

@views_bp.route("/")
def index():
    """
    Public Landing Page for WEBFORTIFY GPT.
    If the user is already authenticated, redirects directly to /dashboard.
    """
    user = get_current_user()
    if user:
        return redirect(url_for("views.dashboard"))
    return render_template("landing.html", active_page="landing")


@views_bp.route("/login", methods=["GET", "POST"])
def login():
    """User authentication login page."""
    user = get_current_user()
    if user:
        return redirect(url_for("views.dashboard"))

    error = None
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))

        if not identifier or not password:
            error = "Both username/email and password are required."
        else:
            authenticated_user = authenticate_user(identifier, password)
            if authenticated_user:
                login_user(authenticated_user)
                next_url = request.args.get("next") or url_for("views.dashboard")
                return redirect(next_url)
            else:
                error = "Invalid username/email or password."

    return render_template("login.html", error=error)


@views_bp.route("/register", methods=["GET", "POST"])
def register():
    """New security user registration."""
    user = get_current_user()
    if user:
        return redirect(url_for("views.dashboard"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        full_name = request.form.get("full_name", "").strip()
        company = request.form.get("company", "").strip()

        if not username or not email or not password:
            error = "Username, email, and password are required."
        elif password != confirm_password:
            error = "Passwords do not match."
        elif len(password) < 6:
            error = "Password must be at least 6 characters long."
        else:
            try:
                new_user = create_user(
                    username=username,
                    email=email,
                    password=password,
                    full_name=full_name,
                    company=company
                )
                login_user(new_user)
                return redirect(url_for("views.dashboard"))
            except ValueError as ve:
                error = str(ve)
            except Exception as e:
                error = f"Registration failed: {str(e)}"

    return render_template("register.html", error=error)


@views_bp.route("/logout")
def logout():
    """Logs out current user and redirects to landing page."""
    logout_user()
    return redirect(url_for("views.index"))


# ==========================================
# 1. MAIN SECURITY DASHBOARD
# ==========================================

@views_bp.route("/dashboard")
@login_required
def dashboard():
    """Main cybersecurity dashboard displaying live metrics for the logged-in user."""
    user = get_current_user()
    stats = get_dashboard_stats(user_id=user["id"])
    alerts = get_alerts_by_user(user_id=user["id"], unread_only=True, limit=5)
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        user=user,
        stats=stats,
        alerts=alerts
    )


# ==========================================
# 2. WEBSITE URL SCANNER
# ==========================================

@views_bp.route("/scan")
@login_required
def new_scan():
    """Security scan launcher with Basic / Advanced mode and live progress monitor."""
    user = get_current_user()
    zap_online = zap_client.is_available()
    zap_version = zap_client.get_version() if zap_online else None
    return render_template(
        "new_scan.html",
        active_page="scan",
        user=user,
        zap_online=zap_online,
        zap_version=zap_version
    )


# ==========================================
# 3. VULNERABILITY ANALYSIS MODULE
# ==========================================

@views_bp.route("/vulnerabilities")
@login_required
def vulnerabilities():
    """Vulnerability assessment explorer with severity filters, evidence, and AI consultation link."""
    user = get_current_user()
    scan_id = request.args.get("scan_id")
    category = request.args.get("category")
    severity = request.args.get("severity")
    finding_type = request.args.get("finding_type")

    user_scans = get_all_scans(user_id=user["id"], limit=50)

    if scan_id:
        scan = get_scan(scan_id, user_id=user["id"])
        findings = get_findings_by_scan(scan_id, user_id=user["id"])
    else:
        scan = None
        findings = get_all_findings(
            user_id=user["id"],
            category=category,
            severity=severity,
            finding_type=finding_type,
            limit=200
        )

    return render_template(
        "vulnerabilities.html",
        active_page="vulnerabilities",
        user=user,
        scan=scan,
        user_scans=user_scans,
        findings=findings,
        selected_scan_id=scan_id,
        selected_category=category,
        selected_severity=severity,
        selected_finding_type=finding_type
    )


# ==========================================
# 4. SECURITY MONITORING MODULE
# ==========================================

@views_bp.route("/monitoring")
@login_required
def monitoring():
    """Security monitoring center: monitored websites, comparisons, score changes, schedules, alerts."""
    user = get_current_user()
    targets_summary = get_monitored_targets_summary(user_id=user["id"])
    schedules = get_schedules_by_user(user_id=user["id"])
    alerts = get_alerts_by_user(user_id=user["id"], limit=20)
    user_scans = get_all_scans(user_id=user["id"], limit=50)

    # Check for direct scan comparison request
    scan1_id = request.args.get("scan1")
    scan2_id = request.args.get("scan2")
    comparison = None
    if scan1_id and scan2_id:
        comparison = compare_scans(scan1_id, scan2_id, user_id=user["id"])

    return render_template(
        "monitoring.html",
        active_page="monitoring",
        user=user,
        targets_summary=targets_summary,
        schedules=schedules,
        alerts=alerts,
        user_scans=user_scans,
        comparison=comparison,
        selected_scan1=scan1_id,
        selected_scan2=scan2_id
    )


# ==========================================
# 5. INTEGRATED WEBFORTIFY GPT ASSISTANT
# ==========================================

@views_bp.route("/assistant")
@login_required
def assistant():
    """Integrated AI-powered cybersecurity assistant workspace."""
    user = get_current_user()
    conversations = get_conversations_by_user(user_id=user["id"], limit=20)

    # Active conversation
    conv_id = request.args.get("conv_id")
    active_conv = None
    messages = []
    if conv_id:
        active_conv = get_conversation(conv_id, user_id=user["id"])
        if active_conv:
            messages = get_chat_messages(conv_id)

    # Preloaded context (if user arrived via 'Ask WEBFORTIFY GPT' on a vulnerability)
    finding_id = request.args.get("finding_id")
    preloaded_finding = None
    if finding_id:
        try:
            preloaded_finding = get_finding_by_id(int(finding_id), user_id=user["id"])
        except (ValueError, TypeError):
            pass

    return render_template(
        "assistant.html",
        active_page="assistant",
        user=user,
        conversations=conversations,
        active_conv=active_conv,
        messages=messages,
        preloaded_finding=preloaded_finding
    )


# ==========================================
# 6. SCAN HISTORY MODULE
# ==========================================

@views_bp.route("/history")
@login_required
def history():
    """Scan history log with search, duration metrics, comparison trigger, and deletion."""
    user = get_current_user()
    scans = get_all_scans(user_id=user["id"], limit=100)
    return render_template("history.html", active_page="history", user=user, scans=scans)


# ==========================================
# 7. SCAN REPORTS MODULE
# ==========================================

@views_bp.route("/reports")
@login_required
def reports():
    """Security assessment reports hub with PDF downloads and online report view."""
    user = get_current_user()
    user_reports = get_reports_by_user(user_id=user["id"], limit=100)
    user_scans = get_all_scans(user_id=user["id"], limit=100)

    # View report online if scan_id provided
    view_scan_id = request.args.get("view_scan")
    view_scan = None
    view_findings = []
    if view_scan_id:
        view_scan = get_scan(view_scan_id, user_id=user["id"])
        if view_scan:
            view_findings = get_findings_by_scan(view_scan_id, user_id=user["id"])

    return render_template(
        "reports.html",
        active_page="reports",
        user=user,
        reports=user_reports,
        scans=user_scans,
        view_scan=view_scan,
        view_findings=view_findings
    )


# ==========================================
# 8. USER PROFILE & ACCOUNT MANAGEMENT
# ==========================================

@views_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """User profile management, account settings, and OpenAI API key configuration."""
    user = get_current_user()
    message = None
    error = None

    if request.method == "POST":
        action = request.form.get("action")
        if action == "update_profile":
            full_name = request.form.get("full_name", "").strip()
            company = request.form.get("company", "").strip()
            openai_api_key = request.form.get("openai_api_key", "").strip()
            update_user_profile(user["id"], full_name, company, openai_api_key)
            # Reload user
            user = get_user_by_id(user["id"])
            session["full_name"] = full_name or user["username"]
            message = "Profile details updated successfully."
        elif action == "change_password":
            old_pwd = request.form.get("old_password", "")
            new_pwd = request.form.get("new_password", "")
            confirm_pwd = request.form.get("confirm_password", "")
            if new_pwd != confirm_pwd:
                error = "New passwords do not match."
            else:
                success, msg = change_user_password(user["id"], old_pwd, new_pwd)
                if success:
                    message = msg
                else:
                    error = msg

    return render_template(
        "profile.html",
        active_page="profile",
        user=user,
        message=message,
        error=error
    )


# ==========================================
# SYSTEM ABOUT / METHODOLOGY
# ==========================================

@views_bp.route("/about")
def about():
    """Overview of WEBFORTIFY GPT architecture, methodology, and OWASP mapping."""
    user = get_current_user()
    return render_template("about.html", active_page="about", user=user)
