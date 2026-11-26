import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

try:
    from database.models import (
        User, UserProfile, WebsiteTarget, Scan, Finding, Report, Schedule, Alert, Conversation, ChatMessage, AuditLog
    )
    __all__ = [
        "User", "UserProfile", "WebsiteTarget", "Scan", "Finding", "Report", "Schedule", "Alert", "Conversation", "ChatMessage", "AuditLog"
    ]
except ImportError:
    __all__ = []
