"""
WEBFORTIFY - User Authentication & Session Security Helpers
Provides decorators, password validation, and user context access for Flask endpoints.
"""

from functools import wraps
from flask import session, redirect, url_for, request, jsonify, g
from typing import Optional, Dict, Any
from database import get_user_by_id


def get_current_user() -> Optional[Dict[str, Any]]:
    """Retrieves authenticated user from session or cached request context."""
    if hasattr(g, "current_user") and g.current_user is not None:
        return g.current_user

    user_id = session.get("user_id")
    if not user_id:
        return None

    user = get_user_by_id(user_id)
    if not user:
        # User may have been removed or session invalidated
        session.clear()
        return None

    g.current_user = user
    return user


def login_required(f):
    """
    Decorator protecting routes from unauthenticated access.
    Returns 401 JSON response for API routes and redirects to /login for view templates.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({
                    "success": False,
                    "error": "Authentication required to access this resource.",
                    "code": "UNAUTHORIZED"
                }), 401

            return redirect(url_for("views.login", next=request.url))

        return f(*args, **kwargs)

    return decorated_function


def admin_required(f):
    """Decorator requiring administrative security role."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "error": "Authentication required."}), 401
            return redirect(url_for("views.login", next=request.url))

        if user.get("role") != "administrator":
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "error": "Administrative privileges required."}), 403
            return redirect(url_for("views.dashboard"))

        return f(*args, **kwargs)

    return decorated_function


def login_user(user: Dict[str, Any]):
    """Establishes authenticated session."""
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user.get("role", "security_analyst")
    session["full_name"] = user.get("full_name") or user["username"]
    session.permanent = True


def logout_user():
    """Terminates session."""
    session.clear()
