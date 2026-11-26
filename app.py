"""
WEBFORTIFY GPT - An Intelligent Web Application Security Testing and Vulnerability Assessment Platform
Main Application Entry Point and Flask Factory
"""

import os
import datetime
import logging
from flask import Flask, render_template, jsonify, session, g, request, Response
from config import Config
from database import init_db, get_alerts_by_user
from routes import views_bp, api_bp
from modules.auth import get_current_user
from modules.scheduler import scheduler_manager
from modules.realtime import init_socketio, socketio


def configure_logging(app: Flask):
    """Configures structured server logging."""
    log_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    logging.basicConfig(
        level=logging.DEBUG if app.config.get("DEBUG") else logging.INFO,
        format=log_format
    )


def create_app(config_class=Config) -> Flask:
    """Application factory for WEBFORTIFY GPT."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(config_class)

    # Propagate testing flags and DB path to base Config for background worker threads
    Config.TESTING = app.config.get("TESTING", False)
    if app.config.get("DATABASE"):
        Config.DATABASE = app.config.get("DATABASE")

    # Secure Session Cookies
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,  # Set to True in HTTPS production
        PERMANENT_SESSION_LIFETIME=datetime.timedelta(days=7)
    )

    configure_logging(app)

    # Initialize database tables and migrations
    with app.app_context():
        init_db(app.config.get("DATABASE"))

    # Start background recurring scan scheduler
    try:
        scheduler_manager.start()
    except Exception as e:
        app.logger.warning(f"Could not start scheduler daemon: {e}")

    # Initialize real-time SocketIO
    init_socketio(app)

    # Cross-Origin Resource Sharing (CORS) for React SPA frontend
    @app.after_request
    def add_cors_headers(response):
        origin = request.headers.get("Origin")
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With, Accept"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        return response

    @app.before_request
    def handle_preflight():
        if request.method == "OPTIONS":
            response = app.make_default_options_response()
            origin = request.headers.get("Origin")
            if origin:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Allow-Credentials"] = "true"
                response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With, Accept"
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            return response

    # Register blueprints
    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    # Global Context Processor: Injects current user and notifications into all templates
    @app.context_processor
    def inject_global_template_vars():
        user = get_current_user()
        unread_alerts_count = 0
        if user:
            alerts = get_alerts_by_user(user["id"], unread_only=True, limit=10)
            unread_alerts_count = len(alerts)
        return {
            "current_user": user,
            "unread_alerts_count": unread_alerts_count,
            "platform_name": "WEBFORTIFY GPT",
            "current_year": datetime.datetime.now().year
        }

    # Custom Jinja filters
    @app.template_filter("format_datetime")
    def format_datetime(val):
        if not val:
            return "N/A"
        try:
            return str(val)[:19].replace("T", " ")
        except Exception:
            return str(val)

    @app.template_filter("badge_color")
    def badge_color(severity):
        s = str(severity).capitalize()
        mapping = {
            "Critical": "badge-critical",
            "High": "badge-high",
            "Medium": "badge-medium",
            "Low": "badge-low",
            "Info": "badge-info",
            "Informational": "badge-info"
        }
        return mapping.get(s, "badge-info")

    @app.template_filter("finding_badge")
    def finding_badge(ftype):
        t = str(ftype).lower()
        if t == "confirmed":
            return "badge-confirmed"
        elif t == "potential":
            return "badge-potential"
        else:
            return "badge-info"

    # Global HTTP Error Handlers
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("base.html", active_page="", content_override="""
            <div class="empty-state text-center py-5">
                <i class="bi bi-shield-slash display-1 text-warning mb-3"></i>
                <h3 class="mt-2 text-white">404 - Resource Not Found</h3>
                <p class="text-secondary">The requested security module or endpoint does not exist.</p>
                <a href="/dashboard" class="btn btn-outline-cyan mt-3"><i class="bi bi-speedometer2"></i> Return to Security Dashboard</a>
            </div>
        """), 404

    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({
            "success": False,
            "error": "Internal server error occurred within the security platform."
        }), 500

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.logger.info(f"Starting WEBFORTIFY GPT Platform on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=True)
