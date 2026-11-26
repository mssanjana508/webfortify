"""
WEBFORTIFY - SQLAlchemy Declarative Models
Provides ORM models for PostgreSQL and SQLite persistence layers.
Models: User, UserProfile, WebsiteTarget, ScanConfiguration, Scan, Finding, Report, Schedule, Alert, Conversation, ChatMessage, AuditLog, Setting.
"""

import datetime
import uuid
from typing import Dict, Any, Optional

try:
    from sqlalchemy import (
        Column, String, Integer, Float, Boolean, Text, DateTime, ForeignKey, Index, CheckConstraint
    )
    from sqlalchemy.orm import declarative_base, relationship

    Base = declarative_base()

    class User(Base):
        __tablename__ = "users"

        id = Column(String(64), primary_key=True, default=lambda: f"USR-{uuid.uuid4().hex[:10].upper()}")
        username = Column(String(80), unique=True, nullable=False, index=True)
        email = Column(String(120), unique=True, nullable=False, index=True)
        password_hash = Column(String(255), nullable=False)
        full_name = Column(String(150), default="")
        company = Column(String(150), default="")
        role = Column(String(50), default="security_analyst")
        openai_api_key = Column(String(255), nullable=True)
        is_active = Column(Boolean, default=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)
        last_login = Column(DateTime, nullable=True)

        # Relationships
        scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")
        reports = relationship("Report", back_populates="user", cascade="all, delete-orphan")
        schedules = relationship("Schedule", back_populates="user", cascade="all, delete-orphan")
        alerts = relationship("Alert", back_populates="user", cascade="all, delete-orphan")
        conversations = relationship("Conversation", back_populates="user", cascade="all, delete-orphan")
        targets = relationship("WebsiteTarget", back_populates="user", cascade="all, delete-orphan")
        profile = relationship("UserProfile", back_populates="user", uselist=False, cascade="all, delete-orphan")

        def to_dict(self) -> Dict[str, Any]:
            return {
                "id": self.id,
                "username": self.username,
                "email": self.email,
                "full_name": self.full_name or "",
                "company": self.company or "",
                "role": self.role,
                "is_active": self.is_active,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "last_login": self.last_login.isoformat() if self.last_login else None
            }


    class UserProfile(Base):
        __tablename__ = "user_profiles"

        id = Column(String(64), primary_key=True, default=lambda: f"PROF-{uuid.uuid4().hex[:10].upper()}")
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
        avatar_url = Column(String(255), nullable=True)
        notification_email = Column(Boolean, default=True)
        alert_critical_only = Column(Boolean, default=False)
        theme_preference = Column(String(30), default="dark")
        updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

        user = relationship("User", back_populates="profile")


    class WebsiteTarget(Base):
        __tablename__ = "website_targets"

        id = Column(String(64), primary_key=True, default=lambda: f"TGT-{uuid.uuid4().hex[:10].upper()}")
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        target_url = Column(String(500), nullable=False)
        hostname = Column(String(255), nullable=False, index=True)
        is_authorized = Column(Boolean, default=True)
        authorization_contact = Column(String(255), default="")
        verification_token = Column(String(128), default="")
        is_verified = Column(Boolean, default=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)
        last_scanned = Column(DateTime, nullable=True)

        user = relationship("User", back_populates="targets")
        scans = relationship("Scan", back_populates="target")

        def to_dict(self) -> Dict[str, Any]:
            return {
                "id": self.id,
                "user_id": self.user_id,
                "target_url": self.target_url,
                "hostname": self.hostname,
                "is_authorized": self.is_authorized,
                "is_verified": self.is_verified,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "last_scanned": self.last_scanned.isoformat() if self.last_scanned else None
            }


    class Scan(Base):
        __tablename__ = "scans"

        id = Column(String(64), primary_key=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        target_id = Column(String(64), ForeignKey("website_targets.id", ondelete="SET NULL"), nullable=True)
        target_url = Column(String(500), nullable=False)
        scan_mode = Column(String(30), default="basic")
        scanner_engine = Column(String(150), default="WEBFORTIFY Built-in Core Scanner")
        status = Column(String(30), nullable=False, default="pending", index=True)
        current_stage = Column(String(255), default="Initialized")
        progress = Column(Integer, default=0)
        security_score = Column(Integer, default=100)
        security_grade = Column(String(10), default="A+")
        critical_count = Column(Integer, default=0)
        high_count = Column(Integer, default=0)
        medium_count = Column(Integer, default=0)
        low_count = Column(Integer, default=0)
        info_count = Column(Integer, default=0)
        total_findings = Column(Integer, default=0)
        scan_duration = Column(Float, default=0.0)
        is_authorized = Column(Integer, default=1)
        started_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
        completed_at = Column(DateTime, nullable=True)
        error_message = Column(Text, nullable=True)

        user = relationship("User", back_populates="scans")
        target = relationship("WebsiteTarget", back_populates="scans")
        findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
        reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")

        def to_dict(self) -> Dict[str, Any]:
            return {
                "id": self.id,
                "user_id": self.user_id,
                "target_url": self.target_url,
                "scan_mode": self.scan_mode,
                "scanner_engine": self.scanner_engine,
                "status": self.status,
                "current_stage": self.current_stage,
                "progress": self.progress,
                "security_score": self.security_score,
                "security_grade": self.security_grade,
                "critical_count": self.critical_count,
                "high_count": self.high_count,
                "medium_count": self.medium_count,
                "low_count": self.low_count,
                "info_count": self.info_count,
                "total_findings": self.total_findings,
                "scan_duration": self.scan_duration,
                "is_authorized": self.is_authorized,
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "completed_at": self.completed_at.isoformat() if self.completed_at else None,
                "error_message": self.error_message
            }


    class Finding(Base):
        __tablename__ = "findings"

        id = Column(Integer, primary_key=True, autoincrement=True)
        scan_id = Column(String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
        category = Column(String(150), nullable=False, index=True)
        name = Column(String(255), nullable=False)
        severity = Column(String(30), nullable=False, index=True)
        finding_type = Column(String(30), default="confirmed")
        affected_url = Column(String(1000), nullable=True)
        affected_component = Column(String(255), nullable=True)
        description = Column(Text, nullable=True)
        evidence = Column(Text, nullable=True)
        impact = Column(Text, nullable=True)
        remediation = Column(Text, nullable=True)
        prevention = Column(Text, nullable=True)
        cwe_id = Column(String(50), nullable=True)
        owasp_category = Column(String(150), nullable=True)
        references_json = Column(Text, nullable=True)
        confidence = Column(String(30), default="High")
        created_at = Column(DateTime, default=datetime.datetime.utcnow)

        scan = relationship("Scan", back_populates="findings")

        def to_dict(self) -> Dict[str, Any]:
            import json
            refs = []
            if self.references_json:
                try:
                    refs = json.loads(self.references_json)
                except Exception:
                    refs = [self.references_json]
            return {
                "id": self.id,
                "scan_id": self.scan_id,
                "category": self.category,
                "name": self.name,
                "severity": self.severity,
                "finding_type": self.finding_type,
                "affected_url": self.affected_url,
                "affected_component": self.affected_component,
                "description": self.description,
                "evidence": self.evidence,
                "impact": self.impact,
                "remediation": self.remediation,
                "prevention": self.prevention,
                "cwe_id": self.cwe_id,
                "owasp_category": self.owasp_category,
                "references": refs,
                "confidence": self.confidence,
                "created_at": self.created_at.isoformat() if self.created_at else None
            }


    class Report(Base):
        __tablename__ = "reports"

        id = Column(String(64), primary_key=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        scan_id = Column(String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
        filename = Column(String(255), nullable=False)
        file_path = Column(String(500), nullable=False)
        report_format = Column(String(20), default="pdf")
        generated_at = Column(DateTime, default=datetime.datetime.utcnow)

        user = relationship("User", back_populates="reports")
        scan = relationship("Scan", back_populates="reports")


    class Schedule(Base):
        __tablename__ = "schedules"

        id = Column(String(64), primary_key=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        target_url = Column(String(500), nullable=False)
        scan_mode = Column(String(30), default="basic")
        frequency = Column(String(30), default="weekly")
        is_active = Column(Boolean, default=True, index=True)
        last_run = Column(DateTime, nullable=True)
        next_run = Column(DateTime, nullable=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)

        user = relationship("User", back_populates="schedules")


    class Alert(Base):
        __tablename__ = "alerts"

        id = Column(Integer, primary_key=True, autoincrement=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        scan_id = Column(String(64), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
        alert_type = Column(String(100), nullable=False)
        title = Column(String(255), nullable=False)
        message = Column(Text, nullable=False)
        severity = Column(String(30), nullable=False)
        is_read = Column(Boolean, default=False, index=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)

        user = relationship("User", back_populates="alerts")


    class Conversation(Base):
        __tablename__ = "conversations"

        id = Column(String(64), primary_key=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
        scan_id = Column(String(64), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
        title = Column(String(255), nullable=False)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)
        updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

        user = relationship("User", back_populates="conversations")
        messages = relationship("ChatMessage", back_populates="conversation", cascade="all, delete-orphan")


    class ChatMessage(Base):
        __tablename__ = "chat_messages"

        id = Column(Integer, primary_key=True, autoincrement=True)
        conversation_id = Column(String(64), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True)
        role = Column(String(30), nullable=False)
        content = Column(Text, nullable=False)
        context_meta = Column(Text, nullable=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow)

        conversation = relationship("Conversation", back_populates="messages")


    class AuditLog(Base):
        __tablename__ = "audit_logs"

        id = Column(Integer, primary_key=True, autoincrement=True)
        user_id = Column(String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
        action = Column(String(100), nullable=False)
        resource = Column(String(100), nullable=True)
        details = Column(Text, nullable=True)
        ip_address = Column(String(45), nullable=True)
        created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)

except ImportError:
    # SQLAlchemy not installed; db.py handles sqlite3 directly
    Base = None
