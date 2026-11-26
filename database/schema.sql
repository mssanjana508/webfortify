-- ==============================================================================
-- WEBFORTIFY - Enterprise PostgreSQL Database Schema
-- Intelligent Web Application Security Testing & Vulnerability Assessment Platform
-- ==============================================================================

-- 1. Users & Authentication
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(64) PRIMARY KEY,
    username VARCHAR(80) UNIQUE NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(150),
    company VARCHAR(150),
    role VARCHAR(50) DEFAULT 'security_analyst' CHECK (role IN ('security_analyst', 'administrator', 'auditor')),
    openai_api_key VARCHAR(255),
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- 2. User Profiles (Extended Settings & Preferences)
CREATE TABLE IF NOT EXISTS user_profiles (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    avatar_url VARCHAR(255),
    notification_email BOOLEAN DEFAULT TRUE,
    alert_critical_only BOOLEAN DEFAULT FALSE,
    theme_preference VARCHAR(30) DEFAULT 'dark',
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 3. Authorized Website Targets
CREATE TABLE IF NOT EXISTS website_targets (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url VARCHAR(500) NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    is_authorized BOOLEAN DEFAULT TRUE,
    authorization_contact VARCHAR(255),
    verification_token VARCHAR(128),
    is_verified BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_scanned TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_targets_user_id ON website_targets(user_id);
CREATE INDEX IF NOT EXISTS idx_targets_hostname ON website_targets(hostname);

-- 4. Scan Configurations
CREATE TABLE IF NOT EXISTS scan_configurations (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    config_name VARCHAR(100) NOT NULL,
    scan_mode VARCHAR(30) DEFAULT 'basic' CHECK (scan_mode IN ('basic', 'advanced', 'passive')),
    timeout_seconds INTEGER DEFAULT 12,
    request_delay REAL DEFAULT 0.5,
    user_agent VARCHAR(255),
    check_headers BOOLEAN DEFAULT TRUE,
    check_ssl BOOLEAN DEFAULT TRUE,
    check_cookies BOOLEAN DEFAULT TRUE,
    check_csrf BOOLEAN DEFAULT TRUE,
    check_sqli BOOLEAN DEFAULT TRUE,
    check_xss BOOLEAN DEFAULT TRUE,
    enable_zap BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 5. Website Scans Master Table
CREATE TABLE IF NOT EXISTS scans (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id VARCHAR(64) REFERENCES website_targets(id) ON DELETE SET NULL,
    target_url VARCHAR(500) NOT NULL,
    scan_mode VARCHAR(30) DEFAULT 'basic' CHECK (scan_mode IN ('basic', 'advanced', 'passive')),
    scanner_engine VARCHAR(150) DEFAULT 'WEBFORTIFY Built-in Core Scanner',
    status VARCHAR(30) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'scanning', 'completed', 'failed', 'stopped')),
    current_stage VARCHAR(255) DEFAULT 'Initialized',
    progress INTEGER DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
    security_score INTEGER DEFAULT 100 CHECK (security_score >= 0 AND security_score <= 100),
    security_grade VARCHAR(10) DEFAULT 'A+',
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0,
    scan_duration REAL DEFAULT 0.0,
    is_authorized INTEGER DEFAULT 1,
    started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

-- 6. Vulnerabilities / Findings
CREATE TABLE IF NOT EXISTS findings (
    id SERIAL PRIMARY KEY,
    scan_id VARCHAR(64) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category VARCHAR(150) NOT NULL,
    name VARCHAR(255) NOT NULL,
    severity VARCHAR(30) NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info', 'Informational')),
    finding_type VARCHAR(30) DEFAULT 'confirmed' CHECK (finding_type IN ('confirmed', 'potential', 'informational')),
    affected_url VARCHAR(1000),
    affected_component VARCHAR(255),
    description TEXT,
    evidence TEXT,
    impact TEXT,
    remediation TEXT,
    prevention TEXT,
    cwe_id VARCHAR(50),
    owasp_category VARCHAR(150),
    references_json TEXT,
    confidence VARCHAR(30) DEFAULT 'High',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);

-- 7. Security Reports
CREATE TABLE IF NOT EXISTS reports (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id VARCHAR(64) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    filename VARCHAR(255) NOT NULL,
    file_path VARCHAR(500) NOT NULL,
    report_format VARCHAR(20) DEFAULT 'pdf' CHECK (report_format IN ('pdf', 'json', 'csv')),
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);
CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);

-- 8. Security Monitoring & Recurring Schedules
CREATE TABLE IF NOT EXISTS schedules (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url VARCHAR(500) NOT NULL,
    scan_mode VARCHAR(30) DEFAULT 'basic' CHECK (scan_mode IN ('basic', 'advanced')),
    frequency VARCHAR(30) DEFAULT 'weekly' CHECK (frequency IN ('daily', 'weekly', 'monthly')),
    is_active BOOLEAN DEFAULT TRUE,
    last_run TIMESTAMP WITH TIME ZONE,
    next_run TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_schedules_user_id ON schedules(user_id);
CREATE INDEX IF NOT EXISTS idx_schedules_is_active ON schedules(is_active);

-- 9. Security Alerts & Telemetry
CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id VARCHAR(64) REFERENCES scans(id) ON DELETE SET NULL,
    alert_type VARCHAR(100) NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    severity VARCHAR(30) NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
    is_read BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_user_id ON alerts(user_id);
CREATE INDEX IF NOT EXISTS idx_alerts_is_read ON alerts(is_read);

-- 10. AI Conversations (WEBFORTIFY GPT Sessions)
CREATE TABLE IF NOT EXISTS conversations (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id VARCHAR(64) REFERENCES scans(id) ON DELETE SET NULL,
    title VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_conversations_user_id ON conversations(user_id);

-- 11. AI Chat Messages
CREATE TABLE IF NOT EXISTS chat_messages (
    id SERIAL PRIMARY KEY,
    conversation_id VARCHAR(64) NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    role VARCHAR(30) NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content TEXT NOT NULL,
    context_meta TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_conv_id ON chat_messages(conversation_id);

-- 12. Security Audit Logs (User Activity & Compliance)
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    resource VARCHAR(100),
    details TEXT,
    ip_address VARCHAR(45),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);

-- 13. System Global Settings
CREATE TABLE IF NOT EXISTS settings (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
