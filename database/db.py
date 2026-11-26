"""
WEBFORTIFY - SQLite Database Layer
Handles schema definition, user authentication, scan records, vulnerability findings,
monitoring schedules, security alerts, AI assistant conversations, and metrics aggregation.
"""

import sqlite3
import datetime
import uuid
import json
import logging
from contextlib import contextmanager
from typing import Dict, Any, List, Optional, Tuple
from werkzeug.security import generate_password_hash, check_password_hash
from config import Config

logger = logging.getLogger("webfortify.db")


def get_db_path(custom_path: Optional[str] = None) -> str:
    if custom_path:
        return custom_path
    try:
        from flask import current_app
        if current_app and current_app.config.get("DATABASE"):
            return current_app.config.get("DATABASE")
    except Exception:
        pass
    return Config.DATABASE


@contextmanager
def get_db_connection(db_path: Optional[str] = None):
    """Context manager for SQLite database connections."""
    path = get_db_path(db_path)
    conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Database transaction error: {e}")
        raise
    finally:
        conn.close()


def _column_exists(cursor, table_name: str, column_name: str) -> bool:
    cursor.execute(f"PRAGMA table_info({table_name});")
    columns = [row[1] for row in cursor.fetchall()]
    return column_name in columns


def init_db(db_path: Optional[str] = None):
    """Initializes tables, indexes, migrations, and default administrator account."""
    path = get_db_path(db_path)
    logger.info(f"Initializing WEBFORTIFY database schema at: {path}")

    with get_db_connection(path) as conn:
        cursor = conn.cursor()

        # 1. Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT,
                company TEXT,
                role TEXT DEFAULT 'security_analyst',
                openai_api_key TEXT,
                created_at TEXT NOT NULL,
                last_login TEXT
            );
        """)

        # 2. Scans master table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                user_id TEXT,
                target_url TEXT NOT NULL,
                scan_mode TEXT DEFAULT 'passive',
                scanner_engine TEXT DEFAULT 'WEBFORTIFY Built-in Core Scanner',
                status TEXT NOT NULL,
                current_stage TEXT DEFAULT 'Initialized',
                progress INTEGER DEFAULT 0,
                security_score INTEGER DEFAULT 100,
                security_grade TEXT DEFAULT 'A+',
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                total_findings INTEGER DEFAULT 0,
                scan_duration REAL DEFAULT 0.0,
                is_authorized INTEGER DEFAULT 1,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                error_message TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
        """)

        # 3. Vulnerabilities / Findings table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                severity TEXT NOT NULL,
                finding_type TEXT DEFAULT 'confirmed',
                affected_url TEXT,
                description TEXT,
                evidence TEXT,
                impact TEXT,
                remediation TEXT,
                prevention TEXT,
                cwe_id TEXT,
                owasp_category TEXT,
                references_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            );
        """)

        # 4. Reports metadata table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_path TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            );
        """)

        # 5. Monitoring schedules table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS schedules (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                target_url TEXT NOT NULL,
                scan_mode TEXT DEFAULT 'basic',
                frequency TEXT DEFAULT 'weekly',
                is_active INTEGER DEFAULT 1,
                last_run TEXT,
                next_run TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
        """)

        # 6. Security alerts table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                scan_id TEXT,
                alert_type TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE SET NULL
            );
        """)

        # 7. AI conversations table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                scan_id TEXT,
                title TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE SET NULL
            );
        """)

        # 8. AI chat messages table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                context_meta TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (conversation_id) REFERENCES conversations (id) ON DELETE CASCADE
            );
        """)

        # 9. Settings table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)

        # 10. Website targets table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS website_targets (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                target_url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                is_authorized INTEGER DEFAULT 1,
                authorization_contact TEXT,
                verification_token TEXT,
                is_verified INTEGER DEFAULT 1,
                created_at TEXT NOT NULL,
                last_scanned TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
        """)

        # 11. Security Audit Logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                action TEXT NOT NULL,
                resource TEXT,
                details TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            );
        """)

        # Run safe migrations for existing tables
        if not _column_exists(cursor, "scans", "user_id"):
            cursor.execute("ALTER TABLE scans ADD COLUMN user_id TEXT;")
        if not _column_exists(cursor, "scans", "scanner_engine"):
            cursor.execute("ALTER TABLE scans ADD COLUMN scanner_engine TEXT DEFAULT 'WEBFORTIFY Built-in Core Scanner';")
        if not _column_exists(cursor, "scans", "is_authorized"):
            cursor.execute("ALTER TABLE scans ADD COLUMN is_authorized INTEGER DEFAULT 1;")

        if not _column_exists(cursor, "findings", "finding_type"):
            cursor.execute("ALTER TABLE findings ADD COLUMN finding_type TEXT DEFAULT 'confirmed';")
        if not _column_exists(cursor, "findings", "prevention"):
            cursor.execute("ALTER TABLE findings ADD COLUMN prevention TEXT;")
        if not _column_exists(cursor, "findings", "references_json"):
            cursor.execute("ALTER TABLE findings ADD COLUMN references_json TEXT;")

        # Indexes for fast querying
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_schedules_user_id ON schedules(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_user_id ON alerts(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_conversations_user_id ON conversations(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_chat_messages_conv_id ON chat_messages(conversation_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_targets_user_id ON website_targets(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);")

        # Create default administrator / security officer account if no users exist
        cursor.execute("SELECT COUNT(*) FROM users;")
        user_count = cursor.fetchone()[0]
        default_admin_id = "USR-ADMIN-0001"
        if user_count == 0:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            admin_pwd_hash = generate_password_hash("Admin@12345")
            cursor.execute("""
                INSERT INTO users (id, username, email, password_hash, full_name, company, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                default_admin_id,
                "admin",
                "admin@webfortify.local",
                admin_pwd_hash,
                "Lead Security Auditor",
                "WEBFORTIFY Security Labs",
                "administrator",
                now_iso
            ))
            logger.info("Created default administrator account: admin / Admin@12345")

        # Assign any orphaned scans to the admin user
        cursor.execute("UPDATE scans SET user_id = ? WHERE user_id IS NULL OR user_id = '';", (default_admin_id,))

        # Seed default settings if empty
        default_settings = {
            "timeout": str(Config.DEFAULT_TIMEOUT),
            "user_agent": Config.USER_AGENT,
            "rate_delay": str(Config.REQUEST_DELAY),
            "ssrf_strict": "true",
            "active_testing": "false",
            "zap_api_url": "http://127.0.0.1:8080",
            "zap_api_key": ""
        }
        for k, v in default_settings.items():
            cursor.execute("""
                INSERT OR IGNORE INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
            """, (k, v, datetime.datetime.now(datetime.timezone.utc).isoformat()))


# ==========================================
# USER AUTHENTICATION & MANAGEMENT
# ==========================================

def create_user(
    username: str,
    email: str,
    password: str,
    full_name: str = "",
    company: str = "",
    role: str = "security_analyst",
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """Registers a new user with hashed password."""
    username = username.strip().lower()
    email = email.strip().lower()

    if not username or len(username) < 3:
        raise ValueError("Username must be at least 3 characters long.")
    if not email or "@" not in email:
        raise ValueError("Valid email address is required.")
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")

    user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
    pwd_hash = generate_password_hash(password)
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db_connection(db_path) as conn:
        # Check uniqueness
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email)
        ).fetchone()
        if existing:
            raise ValueError("Username or email is already registered.")

        conn.execute("""
            INSERT INTO users (id, username, email, password_hash, full_name, company, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, username, email, pwd_hash, full_name, company, role, now_str))

    return {
        "id": user_id,
        "username": username,
        "email": email,
        "full_name": full_name,
        "company": company,
        "role": role,
        "created_at": now_str
    }


def authenticate_user(
    username_or_email: str,
    password: str,
    db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Verifies credentials and updates last login timestamp."""
    ident = username_or_email.strip().lower()
    with get_db_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (ident, ident)
        ).fetchone()
        if not row:
            return None

        user = dict(row)
        if not check_password_hash(user["password_hash"], password):
            return None

        # Update last login
        now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now_str, user["id"]))
        user["last_login"] = now_str
        # Do not leak hash
        user.pop("password_hash", None)
        return user


def get_user_by_id(user_id: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves safe user profile by ID."""
    with get_db_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return None
        u = dict(row)
        u.pop("password_hash", None)
        return u


def update_user_profile(
    user_id: str,
    full_name: str,
    company: str,
    openai_api_key: Optional[str] = None,
    db_path: Optional[str] = None
) -> bool:
    """Updates user profile details."""
    with get_db_connection(db_path) as conn:
        if openai_api_key is not None:
            conn.execute("""
                UPDATE users
                SET full_name = ?, company = ?, openai_api_key = ?
                WHERE id = ?
            """, (full_name, company, openai_api_key.strip(), user_id))
        else:
            conn.execute("""
                UPDATE users
                SET full_name = ?, company = ?
                WHERE id = ?
            """, (full_name, company, user_id))
        return True


def change_user_password(
    user_id: str,
    old_password: str,
    new_password: str,
    db_path: Optional[str] = None
) -> Tuple[bool, str]:
    """Changes user password after verifying old password."""
    if len(new_password) < 6:
        return False, "New password must be at least 6 characters long."

    with get_db_connection(db_path) as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."

        if not check_password_hash(row["password_hash"], old_password):
            return False, "Current password is incorrect."

        new_hash = generate_password_hash(new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
        return True, "Password successfully updated."


# ==========================================
# SCANS MANAGEMENT (USER ISOLATED)
# ==========================================

def create_scan(
    target_url: str,
    scan_mode: str = "passive",
    user_id: Optional[str] = None,
    scanner_engine: str = "WEBFORTIFY Built-in Core Scanner",
    is_authorized: int = 1,
    db_path: Optional[str] = None
) -> str:
    """Creates a new pending scan record linked to a specific user and returns scan ID."""
    scan_id = f"SCAN-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO scans (
                id, user_id, target_url, scan_mode, scanner_engine,
                status, current_stage, progress, security_score,
                security_grade, is_authorized, started_at
            ) VALUES (?, ?, ?, ?, ?, 'pending', 'Queueing scan...', 0, 100, 'A+', ?, ?)
        """, (scan_id, user_id, target_url, scan_mode, scanner_engine, is_authorized, now_str))

    return scan_id


def update_scan_progress(
    scan_id: str,
    progress: int,
    current_stage: str,
    status: str = "scanning",
    db_path: Optional[str] = None
):
    """Updates the ongoing progress, stage message, and status of a scan."""
    with get_db_connection(db_path) as conn:
        conn.execute("""
            UPDATE scans
            SET progress = ?, current_stage = ?, status = ?
            WHERE id = ?
        """, (progress, current_stage, status, scan_id))


def add_finding(scan_id: str, finding: Dict[str, Any], db_path: Optional[str] = None) -> int:
    """Inserts a single vulnerability finding linked to a scan."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    refs = finding.get("references")
    refs_json = json.dumps(refs) if isinstance(refs, (list, dict)) else str(refs or "")

    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            INSERT INTO findings (
                scan_id, category, name, severity, finding_type, affected_url,
                description, evidence, impact, remediation, prevention,
                cwe_id, owasp_category, references_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            finding.get("category", "General"),
            finding.get("name", "Unknown Finding"),
            finding.get("severity", "Low"),
            finding.get("finding_type", "confirmed"),
            finding.get("affected_url", ""),
            finding.get("description", ""),
            finding.get("evidence", ""),
            finding.get("impact", ""),
            finding.get("remediation", ""),
            finding.get("prevention", ""),
            finding.get("cwe_id", ""),
            finding.get("owasp_category", ""),
            refs_json,
            now_str
        ))
        return cursor.lastrowid


def finish_scan(
    scan_id: str,
    security_score: int,
    security_grade: str,
    counts: Dict[str, int],
    duration: float,
    status: str = "completed",
    error_message: Optional[str] = None,
    scanner_engine: Optional[str] = None,
    db_path: Optional[str] = None
):
    """Marks a scan as completed or failed and saves final stats."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        if scanner_engine:
            conn.execute("""
                UPDATE scans
                SET status = ?,
                    current_stage = ?,
                    progress = 100,
                    security_score = ?,
                    security_grade = ?,
                    critical_count = ?,
                    high_count = ?,
                    medium_count = ?,
                    low_count = ?,
                    info_count = ?,
                    total_findings = ?,
                    scan_duration = ?,
                    completed_at = ?,
                    error_message = ?,
                    scanner_engine = ?
                WHERE id = ?
            """, (
                status,
                "Completed" if status == "completed" else "Failed",
                security_score,
                security_grade,
                counts.get("critical", 0),
                counts.get("high", 0),
                counts.get("medium", 0),
                counts.get("low", 0),
                counts.get("info", 0),
                sum(counts.values()),
                round(duration, 2),
                now_str,
                error_message,
                scanner_engine,
                scan_id
            ))
        else:
            conn.execute("""
                UPDATE scans
                SET status = ?,
                    current_stage = ?,
                    progress = 100,
                    security_score = ?,
                    security_grade = ?,
                    critical_count = ?,
                    high_count = ?,
                    medium_count = ?,
                    low_count = ?,
                    info_count = ?,
                    total_findings = ?,
                    scan_duration = ?,
                    completed_at = ?,
                    error_message = ?
                WHERE id = ?
            """, (
                status,
                "Completed" if status == "completed" else "Failed",
                security_score,
                security_grade,
                counts.get("critical", 0),
                counts.get("high", 0),
                counts.get("medium", 0),
                counts.get("low", 0),
                counts.get("info", 0),
                sum(counts.values()),
                round(duration, 2),
                now_str,
                error_message,
                scan_id
            ))

        # Check if we should create security alerts for critical or high findings
        if status == "completed":
            row = conn.execute("SELECT user_id, target_url FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row and row["user_id"]:
                uid = row["user_id"]
                target = row["target_url"]
                crit = counts.get("critical", 0)
                high = counts.get("high", 0)
                if crit > 0 or high > 0:
                    alert_title = f"Vulnerabilities Detected on {target}"
                    alert_msg = f"Security assessment for {target} detected {crit} critical and {high} high risk vulnerabilities. Review remediation steps immediately."
                    conn.execute("""
                        INSERT INTO alerts (user_id, scan_id, alert_type, title, message, severity, is_read, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                    """, (uid, scan_id, "Vulnerability", alert_title, alert_msg, "Critical" if crit > 0 else "High", now_str))


def get_scan(scan_id: str, user_id: Optional[str] = None, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves single scan details. If user_id provided, enforces user isolation."""
    with get_db_connection(db_path) as conn:
        if user_id:
            row = conn.execute("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id)).fetchone()
        else:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()

        if not row:
            return None
        return dict(row)


def get_all_scans(
    user_id: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Returns list of scans ordered by start time descending."""
    with get_db_connection(db_path) as conn:
        if user_id:
            rows = conn.execute("""
                SELECT * FROM scans
                WHERE user_id = ?
                ORDER BY started_at DESC
                LIMIT ? OFFSET ?
            """, (user_id, limit, offset)).fetchall()
        else:
            rows = conn.execute("""
                SELECT * FROM scans
                ORDER BY started_at DESC
                LIMIT ? OFFSET ?
            """, (limit, offset)).fetchall()
        return [dict(r) for r in rows]


def delete_scan(scan_id: str, user_id: Optional[str] = None, db_path: Optional[str] = None) -> bool:
    """Deletes a scan record and cascade deletes associated findings and reports."""
    with get_db_connection(db_path) as conn:
        if user_id:
            cursor = conn.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
        else:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0


def get_findings_by_scan(
    scan_id: str,
    user_id: Optional[str] = None,
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Returns all findings detected for a specific scan with optional user authorization check."""
    with get_db_connection(db_path) as conn:
        if user_id:
            # Verify scan belongs to user
            scan = conn.execute("SELECT id FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id)).fetchone()
            if not scan:
                return []

        rows = conn.execute("""
            SELECT * FROM findings
            WHERE scan_id = ?
            ORDER BY 
                CASE severity
                    WHEN 'Critical' THEN 1
                    WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3
                    WHEN 'Low' THEN 4
                    ELSE 5
                END ASC, id ASC
        """, (scan_id,)).fetchall()
        return [dict(r) for r in rows]


def get_finding_by_id(finding_id: int, user_id: Optional[str] = None, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves single finding by ID with scan metadata."""
    with get_db_connection(db_path) as conn:
        query = """
            SELECT f.*, s.target_url, s.user_id
            FROM findings f
            JOIN scans s ON f.scan_id = s.id
            WHERE f.id = ?
        """
        params = [finding_id]
        if user_id:
            query += " AND s.user_id = ?"
            params.append(user_id)

        row = conn.execute(query, tuple(params)).fetchone()
        return dict(row) if row else None


def get_all_findings(
    user_id: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    finding_type: Optional[str] = None,
    limit: int = 200,
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieves all findings across scans with optional user isolation and filters."""
    query = """
        SELECT f.*, s.target_url
        FROM findings f
        JOIN scans s ON f.scan_id = s.id
        WHERE 1=1
    """
    params = []
    if user_id:
        query += " AND s.user_id = ?"
        params.append(user_id)
    if category:
        query += " AND f.category = ?"
        params.append(category)
    if severity:
        query += " AND f.severity = ?"
        params.append(severity)
    if finding_type:
        query += " AND f.finding_type = ?"
        params.append(finding_type)

    query += """
        ORDER BY 
            CASE f.severity
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
                ELSE 5
            END ASC, f.id DESC
        LIMIT ?
    """
    params.append(limit)

    with get_db_connection(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
        return [dict(r) for r in rows]


# ==========================================
# DASHBOARD & ANALYTICS METRICS
# ==========================================

def get_dashboard_stats(user_id: Optional[str] = None, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculates live aggregated dashboard metrics for the logged-in user."""
    with get_db_connection(db_path) as conn:
        where_clause = "WHERE user_id = ?" if user_id else ""
        params = (user_id,) if user_id else ()

        total_scans = conn.execute(f"SELECT COUNT(*) FROM scans {where_clause}", params).fetchone()[0]

        completed_clause = f"WHERE status = 'completed' {'AND user_id = ?' if user_id else ''}"
        completed_scans = conn.execute(f"SELECT COUNT(*) FROM scans {completed_clause}", params).fetchone()[0]

        failed_clause = f"WHERE status = 'failed' {'AND user_id = ?' if user_id else ''}"
        failed_scans = conn.execute(f"SELECT COUNT(*) FROM scans {failed_clause}", params).fetchone()[0]

        vulnerability_totals = conn.execute(f"""
            SELECT 
                COALESCE(SUM(critical_count), 0) AS critical,
                COALESCE(SUM(high_count), 0) AS high,
                COALESCE(SUM(medium_count), 0) AS medium,
                COALESCE(SUM(low_count), 0) AS low,
                COALESCE(SUM(info_count), 0) AS info,
                COALESCE(SUM(total_findings), 0) AS total
            FROM scans
            {completed_clause}
        """, params).fetchone()

        avg_score_row = conn.execute(f"""
            SELECT COALESCE(AVG(security_score), 100) FROM scans {completed_clause}
        """, params).fetchone()
        avg_score = round(avg_score_row[0], 1) if (avg_score_row and total_scans > 0) else 100.0

        recent_scans = conn.execute(f"""
            SELECT id, target_url, scan_mode, status, security_score, security_grade, total_findings, started_at
            FROM scans
            {where_clause}
            ORDER BY started_at DESC
            LIMIT 5
        """, params).fetchall()

        # Recent reports
        rep_where = "WHERE r.user_id = ?" if user_id else ""
        recent_reports = conn.execute(f"""
            SELECT r.*, s.target_url, s.security_score, s.security_grade
            FROM reports r
            JOIN scans s ON r.scan_id = s.id
            {rep_where}
            ORDER BY r.generated_at DESC
            LIMIT 5
        """, params).fetchall()

        return {
            "total_scans": total_scans,
            "completed_scans": completed_scans,
            "failed_scans": failed_scans,
            "average_security_score": avg_score,
            "vulnerabilities": {
                "critical": vulnerability_totals["critical"] if vulnerability_totals else 0,
                "high": vulnerability_totals["high"] if vulnerability_totals else 0,
                "medium": vulnerability_totals["medium"] if vulnerability_totals else 0,
                "low": vulnerability_totals["low"] if vulnerability_totals else 0,
                "info": vulnerability_totals["info"] if vulnerability_totals else 0,
                "total": vulnerability_totals["total"] if vulnerability_totals else 0
            },
            "recent_scans": [dict(r) for r in recent_scans],
            "recent_reports": [dict(r) for r in recent_reports]
        }


def get_analytics_data(user_id: Optional[str] = None, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Retrieves structured datasets for Chart.js rendering."""
    with get_db_connection(db_path) as conn:
        join_clause = "JOIN scans s ON f.scan_id = s.id"
        where_user = "WHERE s.user_id = ?" if user_id else ""
        params = (user_id,) if user_id else ()

        # Severity breakdown
        severities = conn.execute(f"""
            SELECT f.severity, COUNT(*) as count
            FROM findings f
            {join_clause}
            {where_user}
            GROUP BY f.severity
        """, params).fetchall()

        severity_map = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for s in severities:
            sev_key = s["severity"].capitalize()
            if sev_key in severity_map:
                severity_map[sev_key] = s["count"]
            elif s["severity"] == "Informational":
                severity_map["Info"] = s["count"]

        # Category breakdown
        categories = conn.execute(f"""
            SELECT f.category, COUNT(*) as count
            FROM findings f
            {join_clause}
            {where_user}
            GROUP BY f.category
            ORDER BY count DESC
            LIMIT 10
        """, params).fetchall()

        category_labels = [c["category"] for c in categories]
        category_counts = [c["count"] for c in categories]

        # Scan timeline (last 15 completed scans)
        scan_where = f"WHERE status = 'completed' {'AND user_id = ?' if user_id else ''}"
        timeline = conn.execute(f"""
            SELECT id, target_url, security_score, total_findings, started_at
            FROM scans
            {scan_where}
            ORDER BY started_at ASC
            LIMIT 15
        """, params).fetchall()

        timeline_labels = [f"#{t['id'][-4:]} ({t['target_url'].replace('https://','').replace('http://','')[:15]})" for t in timeline]
        timeline_scores = [t["security_score"] for t in timeline]
        timeline_findings = [t["total_findings"] for t in timeline]

        return {
            "severity_distribution": severity_map,
            "category_distribution": {
                "labels": category_labels,
                "data": category_counts
            },
            "timeline": {
                "labels": timeline_labels,
                "scores": timeline_scores,
                "findings": timeline_findings
            }
        }


# ==========================================
# REPORTS METADATA
# ==========================================

def save_report_record(
    user_id: str,
    scan_id: str,
    filename: str,
    file_path: str,
    db_path: Optional[str] = None
) -> str:
    """Saves a generated PDF report entry."""
    report_id = f"REP-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO reports (id, user_id, scan_id, filename, file_path, generated_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (report_id, user_id, scan_id, filename, file_path, now_str))
    return report_id


def get_reports_by_user(user_id: str, limit: int = 50, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns list of generated reports for a user."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT r.*, s.target_url, s.security_score, s.security_grade, s.total_findings, s.scan_mode
            FROM reports r
            JOIN scans s ON r.scan_id = s.id
            WHERE r.user_id = ?
            ORDER BY r.generated_at DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()
        return [dict(r) for r in rows]


def get_report_by_id(report_id: str, user_id: Optional[str] = None, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieves report metadata."""
    with get_db_connection(db_path) as conn:
        if user_id:
            row = conn.execute("SELECT * FROM reports WHERE id = ? AND user_id = ?", (report_id, user_id)).fetchone()
        else:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return dict(row) if row else None


# ==========================================
# SECURITY MONITORING & SCHEDULES
# ==========================================

def create_schedule(
    user_id: str,
    target_url: str,
    scan_mode: str = "basic",
    frequency: str = "weekly",
    db_path: Optional[str] = None
) -> str:
    """Creates a new recurring automated scan schedule."""
    schedule_id = f"SCHED-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.datetime.now(datetime.timezone.utc)
    now_str = now.isoformat()

    # Calculate next run
    if frequency == "daily":
        next_run = (now + datetime.timedelta(days=1)).isoformat()
    elif frequency == "monthly":
        next_run = (now + datetime.timedelta(days=30)).isoformat()
    else:  # weekly
        next_run = (now + datetime.timedelta(days=7)).isoformat()

    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO schedules (id, user_id, target_url, scan_mode, frequency, is_active, next_run, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
        """, (schedule_id, user_id, target_url, scan_mode, frequency, next_run, now_str))

    return schedule_id


def get_schedules_by_user(user_id: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all scheduled scans for a user."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM schedules
            WHERE user_id = ?
            ORDER BY created_at DESC
        """, (user_id,)).fetchall()
        return [dict(r) for r in rows]


def get_all_active_schedules(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all active schedules across users that are due."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM schedules
            WHERE is_active = 1 AND (next_run <= ? OR next_run IS NULL)
        """, (now_str,)).fetchall()
        return [dict(r) for r in rows]


def update_schedule_run(schedule_id: str, frequency: str, db_path: Optional[str] = None):
    """Updates last run and sets next run time."""
    now = datetime.datetime.now(datetime.timezone.utc)
    if frequency == "daily":
        next_run = (now + datetime.timedelta(days=1)).isoformat()
    elif frequency == "monthly":
        next_run = (now + datetime.timedelta(days=30)).isoformat()
    else:
        next_run = (now + datetime.timedelta(days=7)).isoformat()

    with get_db_connection(db_path) as conn:
        conn.execute("""
            UPDATE schedules
            SET last_run = ?, next_run = ?
            WHERE id = ?
        """, (now.isoformat(), next_run, schedule_id))


def toggle_schedule(schedule_id: str, user_id: str, is_active: bool, db_path: Optional[str] = None) -> bool:
    """Enables or disables an automated scan schedule."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            UPDATE schedules
            SET is_active = ?
            WHERE id = ? AND user_id = ?
        """, (1 if is_active else 0, schedule_id, user_id))
        return cursor.rowcount > 0


def delete_schedule(schedule_id: str, user_id: str, db_path: Optional[str] = None) -> bool:
    """Deletes a schedule."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM schedules WHERE id = ? AND user_id = ?", (schedule_id, user_id))
        return cursor.rowcount > 0


def get_monitored_targets_summary(user_id: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns unique target URLs scanned by the user with their latest scan status and trend."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT DISTINCT target_url FROM scans WHERE user_id = ?
        """, (user_id,)).fetchall()

        summaries = []
        for r in rows:
            target = r["target_url"]
            scans = conn.execute("""
                SELECT * FROM scans
                WHERE user_id = ? AND target_url = ? AND status = 'completed'
                ORDER BY started_at DESC
                LIMIT 2
            """, (user_id, target)).fetchall()

            if not scans:
                # Check for pending/failed
                latest_any = conn.execute("""
                    SELECT * FROM scans WHERE user_id = ? AND target_url = ? ORDER BY started_at DESC LIMIT 1
                """, (user_id, target)).fetchone()
                if latest_any:
                    summaries.append({
                        "target_url": target,
                        "latest_scan": dict(latest_any),
                        "previous_scan": None,
                        "score_delta": 0,
                        "findings_delta": 0,
                        "trend": "neutral"
                    })
                continue

            latest = dict(scans[0])
            prev = dict(scans[1]) if len(scans) > 1 else None

            score_delta = 0
            findings_delta = 0
            trend = "neutral"
            if prev:
                score_delta = latest["security_score"] - prev["security_score"]
                findings_delta = latest["total_findings"] - prev["total_findings"]
                if score_delta > 0:
                    trend = "improving"
                elif score_delta < 0:
                    trend = "declining"

            summaries.append({
                "target_url": target,
                "latest_scan": latest,
                "previous_scan": prev,
                "score_delta": score_delta,
                "findings_delta": findings_delta,
                "trend": trend
            })

        return summaries


def compare_scans(
    scan_id_1: str,
    scan_id_2: str,
    user_id: Optional[str] = None,
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Compares two scans (typically previous vs latest) and returns:
    - newly detected findings
    - resolved findings (existed in scan 1, gone in scan 2)
    - persistent findings (in both)
    - score difference
    """
    scan1 = get_scan(scan_id_1, user_id=user_id, db_path=db_path)
    scan2 = get_scan(scan_id_2, user_id=user_id, db_path=db_path)

    if not scan1 or not scan2:
        return {"error": "One or both scan records could not be found."}

    findings1 = get_findings_by_scan(scan_id_1, user_id=user_id, db_path=db_path)
    findings2 = get_findings_by_scan(scan_id_2, user_id=user_id, db_path=db_path)

    f1_map = {f["name"]: f for f in findings1}
    f2_map = {f["name"]: f for f in findings2}

    newly_detected = [f for name, f in f2_map.items() if name not in f1_map]
    resolved = [f for name, f in f1_map.items() if name not in f2_map]
    persistent = [f for name, f in f2_map.items() if name in f1_map]

    score_delta = scan2.get("security_score", 0) - scan1.get("security_score", 0)

    return {
        "scan1": scan1,
        "scan2": scan2,
        "score_delta": score_delta,
        "new_findings": newly_detected,
        "resolved_findings": resolved,
        "persistent_findings": persistent,
        "new_count": len(newly_detected),
        "resolved_count": len(resolved),
        "persistent_count": len(persistent)
    }


# ==========================================
# SECURITY ALERTS
# ==========================================

def create_alert(
    user_id: str,
    scan_id: Optional[str],
    alert_type: str,
    title: str,
    message: str,
    severity: str = "Info",
    db_path: Optional[str] = None
) -> int:
    """Inserts an automated security alert notification."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            INSERT INTO alerts (user_id, scan_id, alert_type, title, message, severity, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
        """, (user_id, scan_id, alert_type, title, message, severity, now_str))
        return cursor.lastrowid


def get_alerts_by_user(
    user_id: str,
    unread_only: bool = False,
    limit: int = 50,
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieves notifications for a user."""
    with get_db_connection(db_path) as conn:
        where = "WHERE user_id = ?"
        if unread_only:
            where += " AND is_read = 0"
        rows = conn.execute(f"""
            SELECT * FROM alerts
            {where}
            ORDER BY created_at DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()
        return [dict(r) for r in rows]


def mark_alert_read(alert_id: int, user_id: str, db_path: Optional[str] = None) -> bool:
    """Marks a single alert as read."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("UPDATE alerts SET is_read = 1 WHERE id = ? AND user_id = ?", (alert_id, user_id))
        return cursor.rowcount > 0


def mark_all_alerts_read(user_id: str, db_path: Optional[str] = None) -> bool:
    """Marks all alerts for a user as read."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("UPDATE alerts SET is_read = 1 WHERE user_id = ?", (user_id,))
        return cursor.rowcount > 0


# ==========================================
# AI CONVERSATIONS & CHAT MESSAGES
# ==========================================

def create_conversation(
    user_id: str,
    title: str = "New Security Assessment",
    scan_id: Optional[str] = None,
    db_path: Optional[str] = None
) -> str:
    """Initializes a new AI chat conversation session."""
    conv_id = f"CONV-{uuid.uuid4().hex[:10].upper()}"
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO conversations (id, user_id, scan_id, title, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (conv_id, user_id, scan_id, title, now_str, now_str))
    return conv_id


def get_conversations_by_user(
    user_id: str,
    limit: int = 30,
    db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Returns conversation history list for a user."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM conversations
            WHERE user_id = ?
            ORDER BY updated_at DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()
        return [dict(r) for r in rows]


def get_conversation(
    conversation_id: str,
    user_id: Optional[str] = None,
    db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Retrieves conversation metadata."""
    with get_db_connection(db_path) as conn:
        if user_id:
            row = conn.execute("""
                SELECT * FROM conversations WHERE id = ? AND user_id = ?
            """, (conversation_id, user_id)).fetchone()
        else:
            row = conn.execute("SELECT * FROM conversations WHERE id = ?", (conversation_id,)).fetchone()
        return dict(row) if row else None


def add_chat_message(
    conversation_id: str,
    role: str,
    content: str,
    context_meta: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None
) -> int:
    """Appends a message to conversation and updates conversation timestamp."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta_json = json.dumps(context_meta) if context_meta else None

    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            INSERT INTO chat_messages (conversation_id, role, content, context_meta, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (conversation_id, role, content, meta_json, now_str))

        conn.execute("""
            UPDATE conversations SET updated_at = ? WHERE id = ?
        """, (now_str, conversation_id))

        return cursor.lastrowid


def get_chat_messages(conversation_id: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all chat messages for a conversation ordered chronologically."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM chat_messages
            WHERE conversation_id = ?
            ORDER BY id ASC
        """, (conversation_id,)).fetchall()
        return [dict(r) for r in rows]


def delete_conversation(conversation_id: str, user_id: str, db_path: Optional[str] = None) -> bool:
    """Deletes conversation and associated chat messages."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            DELETE FROM conversations WHERE id = ? AND user_id = ?
        """, (conversation_id, user_id))
        return cursor.rowcount > 0


# ==========================================
# SYSTEM SETTINGS
# ==========================================

def get_settings(db_path: Optional[str] = None) -> Dict[str, str]:
    """Retrieves all system configuration settings."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}


def save_setting(key: str, value: str, db_path: Optional[str] = None):
    """Saves or updates a configuration setting."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """, (key, value, now_str))


# ==========================================
# WEBSITE TARGET MANAGEMENT
# ==========================================

def create_target(
    user_id: str,
    target_url: str,
    hostname: str,
    is_authorized: bool = True,
    authorization_contact: str = "",
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """Registers an authorized website target domain for a user."""
    target_id = f"TGT-{uuid.uuid4().hex[:10].upper()}"
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db_connection(db_path) as conn:
        conn.execute("""
            INSERT INTO website_targets (id, user_id, target_url, hostname, is_authorized, authorization_contact, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (target_id, user_id, target_url, hostname, 1 if is_authorized else 0, authorization_contact, now_str))

    return {
        "id": target_id,
        "user_id": user_id,
        "target_url": target_url,
        "hostname": hostname,
        "is_authorized": is_authorized,
        "created_at": now_str
    }


def get_targets_by_user(user_id: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves all authorized targets belonging to user."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM website_targets WHERE user_id = ? ORDER BY created_at DESC
        """, (user_id,)).fetchall()
        return [dict(r) for r in rows]


def delete_target(target_id: str, user_id: str, db_path: Optional[str] = None) -> bool:
    """Deletes an authorized website target."""
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            DELETE FROM website_targets WHERE id = ? AND user_id = ?
        """, (target_id, user_id))
        return cursor.rowcount > 0


# ==========================================
# SECURITY AUDIT LOGGING
# ==========================================

def log_audit_event(
    user_id: Optional[str],
    action: str,
    resource: str = "",
    details: str = "",
    ip_address: str = "",
    db_path: Optional[str] = None
) -> int:
    """Appends an immutable audit event log record for compliance."""
    now_str = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.execute("""
            INSERT INTO audit_logs (user_id, action, resource, details, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_id, action, resource, details, ip_address, now_str))
        return cursor.lastrowid


def get_audit_logs_by_user(user_id: str, limit: int = 100, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves recent security audit logs for a user."""
    with get_db_connection(db_path) as conn:
        rows = conn.execute("""
            SELECT * FROM audit_logs
            WHERE user_id = ? OR user_id IS NULL
            ORDER BY id DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()
        return [dict(r) for r in rows]

