# WEBFORTIFY: Intelligent Web Application Security Testing, Real-Time Vulnerability Assessment and Analysis Platform

[![Python](https://img.shields.io/badge/Python-3.12-blue.svg)](https://python.org)
[![Framework](https://img.shields.io/badge/Backend-Flask_3.1_REST_API-black.svg)](https://flask.palletsprojects.com/)
[![Frontend](https://img.shields.io/badge/Frontend-React.js_18_Tailwind_Chart.js-00f2fe.svg)](https://react.dev/)
[![Database](https://img.shields.io/badge/Database-PostgreSQL_16_SQLAlchemy_SQLite-336791.svg)](https://postgresql.org/)
[![Realtime](https://img.shields.io/badge/Realtime-Socket.IO_SSE_Streaming-green.svg)]()
[![Workers](https://img.shields.io/badge/Workers-Celery_Redis_Distributed-red.svg)](https://docs.celeryq.dev/)
[![Tests](https://img.shields.io/badge/Tests-28%2F28%20Passing-brightgreen.svg)]()
[![Security](https://img.shields.io/badge/SSRF_Guard-Strict_Enforced-green.svg)]()
[![AI](https://img.shields.io/badge/AI_Assistant-WEBFORTIFY_GPT-purple.svg)]()

---

## 1. Executive Summary & Objective

**WEBFORTIFY** is a comprehensive, production-grade cybersecurity platform engineered to assess the security postures of authorized websites, identify genuine vulnerabilities, calculate objective security assessment scores, deliver intelligent remediation guidance, execute automated recurring audits, compile audit-grade PDF security reports, and provide an integrated cybersecurity AI assistant named **WEBFORTIFY GPT**.

> **Important Architecture Clarification:** WEBFORTIFY is the complete cybersecurity application. **WEBFORTIFY GPT** is the dedicated AI assistant module embedded within the platform.

---

## 2. Key Platform Capabilities

1. **Cybersecurity Landing Page:**
   - Minimalist dark cybersecurity theme (`#050811` / `#0a101f`).
   - Distinctive shield branding with tagline: *"Your Intelligent Partner in Web Security."*
   - Description: *"Detect vulnerabilities. Understand risks. Secure your digital world."*
   - Direct access to Authentication (`/login`, `/register`).

2. **User Authentication & Tenant Isolation:**
   - User registration and login with salted scrypt/PBKDF2 password hashing (`werkzeug.security`).
   - Session protection with `HttpOnly` and `SameSite=Lax` cookies.
   - Strict database tenant isolation: Users can only query, view, or manage their own scans, findings, reports, targets, and AI chat histories.
   - User profile with password update and custom OpenAI API key configuration.

3. **Multi-Vector Website Security Scanner:**
   - URL target input with explicit Target Authorization confirmation.
   - **Basic Scan Mode:** Evaluates HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), cookie flags (`HttpOnly`, `Secure`, `SameSite`), TLS certificate validity, issuer, cipher strength, and sensitive files (`robots.txt`, `security.txt`).
   - **Advanced Scan Mode:** Form anti-CSRF token verification, broken authentication indicators, safe heuristic SQL injection syntax error checks, benign parameter canary reflection (XSS) analysis, plus OWASP ZAP API integration.
   - **Strict SSRF Guard:** Pre-flight DNS resolution blocking `localhost`, `127.0.0.1`, `::1`, `0.0.0.0`, RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata services (`169.254.169.254`).
   - Asynchronous worker execution with real-time stage progress streaming.

4. **Real-Time Scanning Experience:**
   - Real-time progress updates via **Flask-SocketIO WebSockets** and **Server-Sent Events (SSE)** (`/api/scan/<scan_id>/stream`), with high-frequency stage polling fallback.
   - Reflects actual scanner pipeline states (URL Validation &rarr; Connectivity &rarr; Headers & Cookies &rarr; TLS &rarr; Information Exposure &rarr; CSRF & Auth &rarr; Heuristics &rarr; ZAP Alerts &rarr; Score & Report Generation).
   - Stop/Cancel scan support at any stage.

5. **Intelligent Vulnerability Assessment:**
   - Evidence-backed finding breakdown: Name, Severity (Critical, High, Medium, Low, Informational), Finding Type (Confirmed, Potential, Informational), Affected URL/Component, Technical Evidence, Potential Impact, Recommended Remediation, and SDLC Prevention.
   - Interactive **"Ask WEBFORTIFY GPT"** action button on each finding to open the AI assistant with preloaded finding context.

6. **Deterministic Security Scoring & Risk Analysis:**
   - 0-100 score calculation and letter grade (A+ to F) using verified vulnerability weights and confidence levels.
   - Floor of zero enforced; never generates random scores.

7. **Integrated WEBFORTIFY GPT Assistant:**
   - AI cybersecurity assistant powered by OpenAI API (`OPENAI_API_KEY`) with an intelligent offline cybersecurity knowledge base fallback.
   - Explains complex findings in simple terms, breaks down real-world attack scenarios, provides copy-pasteable configuration directives (Nginx, Apache, Express, Flask, Django, PHP), and answers general OWASP Top 10 questions.
   - Scan-aware: Retrieves actual scan records and scanner evidence from PostgreSQL/SQLite.

8. **Security Monitoring & Assessment History:**
   - Historical posture drift tracking across monitored websites.
   - Differential Comparison Tool: Compares two scans to compute newly introduced vulnerabilities, resolved/remediated vulnerabilities, and score delta.
   - Automated recurring scheduler daemon (`ScheduleManager`) supporting daily, weekly, and monthly audit schedules.

9. **Audit-Grade Reports & Data Export:**
   - Publication-grade PDF report compiler powered by ReportLab with executive summary, metadata tables, severity matrices, and technical evidence.
   - Structured JSON and CSV data exports.

10. **Authorized Website Target & Audit Log Management:**
    - Register and manage authorized domains and authorization contacts.
    - Immutable security audit trail logging actions, resources, timestamps, and IP addresses.

---

## 3. Technology Stack

### Frontend
- **React.js 18** (Single Page Application in `frontend/`)
- **HTML5 & CSS3**
- **JavaScript (ES Modules)**
- **Tailwind CSS** (Dark cybersecurity design system)
- **Chart.js & react-chartjs-2** (Severity distribution doughnut & score trend lines)
- **Axios** (REST client with automatic credential and session handling)
- **React Router v6** (Client-side routing)
- **Lucide React** (Cybersecurity iconography)
- **Socket.IO Client** (Real-time WebSocket streaming)

### Backend
- **Python 3.10+ / 3.12**
- **Python Flask 3.1**
- **Flask REST API** (`/api/...`)
- **Flask-SocketIO & Server-Sent Events (SSE)** (Real-time progress streaming)
- **Python Security Analysis Modules** (Headers, SSL, Cookies, CSRF, Info Exposure, SQLi, XSS)

### Database
- **PostgreSQL 16** (Enterprise production DDL schema in `database/schema.sql`)
- **SQLAlchemy 2.0** (Declarative ORM models in `database/models.py`)
- **SQLite3 with WAL mode** (Zero-configuration local runtime in `database/db.py`)

### Security Scanning
- **OWASP ZAP API** (`scanner/zap_client.py`)
- **Python Requests & Urllib3**
- **BeautifulSoup 4** (HTML parsing and anti-CSRF token verification)
- **Custom Security Header & SSL/TLS Checkers**

### AI Integration
- **OpenAI API** (`gpt-4o-mini` / `gpt-3.5-turbo`)
- **Backend-based API integration** via environment variables
- **Built-in Offline Cybersecurity Knowledge Base** fallback

### Background Processing
- **Celery & Redis** (`workers/celery_app.py`, `workers/tasks.py`)
- **Native ThreadPool Worker Engine** (`scanner/engine.py`)

### PDF Reporting
- **ReportLab 5.1** (Executive PDF reports in `reports/generator.py`)

---

## 4. Project Structure

```
WEBFORTIFY/
├── frontend/                   # Modern React.js SPA Frontend
│   ├── src/
│   │   ├── components/         # Sidebar, TopBar, StatCard, ScoreGauge, VulnerabilityCard, ScanProgressTracker
│   │   ├── pages/              # Landing, Login, Register, Dashboard, Scanner, Vulnerabilities, Monitoring, Assistant, History, Reports, Profile
│   │   ├── services/           # api.js (Axios API client), socket.js (Real-time SSE/SocketIO streaming)
│   │   ├── App.jsx             # React Router navigation tree
│   │   ├── main.jsx            # React root mount
│   │   └── index.css           # Tailwind CSS directives & cyber design utilities
│   ├── package.json            # React frontend dependencies
│   ├── vite.config.js          # Vite build & reverse-proxy configuration
│   └── tailwind.config.js      # Cybersecurity dark theme palette
│
├── backend/                    # Modular Backend Application Package
│   └── app/
│       ├── authentication/     # Auth helpers & login_required decorators
│       ├── scanner/            # Multi-vector scanner orchestration
│       ├── vulnerabilities/    # Finding queries and classification
│       ├── monitoring/         # Assessment drift and recurring schedules
│       ├── assistant/          # WEBFORTIFY GPT engine & knowledge base
│       ├── reports/            # PDF and data export services
│       ├── models/             # SQLAlchemy ORM models
│       ├── api/                # Blueprint REST API endpoints
│       └── tests/              # Test suite hooks
│
├── database/                   # Persistence Layer
│   ├── schema.sql              # Enterprise PostgreSQL 16 DDL schema
│   ├── models.py               # SQLAlchemy declarative ORM models
│   ├── db.py                   # SQLite persistence layer (WAL mode & foreign keys)
│   └── webfortify.db           # Persistent local database file
│
├── workers/                    # Distributed Background Tasks
│   ├── celery_app.py           # Celery application & Redis broker configuration
│   └── tasks.py                # Asynchronous scan & scheduled monitor tasks
│
├── scanner/                    # Security Scanning Engine
│   ├── engine.py               # Multi-stage asynchronous scanner worker
│   ├── validator.py            # Strict URL normalization & DNS-level SSRF defense
│   ├── zap_client.py           # OWASP ZAP API client integration
│   └── scorer.py               # Deterministic 0-100 scoring & letter grading
│
├── modules/                    # Security Verification Modules
│   ├── realtime.py             # Socket.IO & SSE real-time streaming engine
│   ├── assistant.py            # WEBFORTIFY GPT AI assistant engine & offline knowledge base
│   ├── scheduler.py            # Background recurring scan scheduler daemon
│   ├── auth.py                 # Session authentication helpers
│   ├── headers_checker.py      # HTTP security headers (HSTS, CSP, XFO, etc.)
│   ├── ssl_checker.py          # TLS handshake, certificates, and cipher evaluation
│   ├── cookie_checker.py       # Cookie flags (HttpOnly, Secure, SameSite)
│   ├── csrf_checker.py         # Form anti-CSRF token verification
│   ├── info_exposure_checker.py# Sensitive files (.env, .git, robots.txt, security.txt)
│   ├── sqli_checker.py         # Safe SQL injection syntax error heuristics
│   ├── xss_checker.py          # Benign canary parameter reflection checks
│   └── auth_checker.py         # Unencrypted form and authentication checks
│
├── reports/                    # Reporting Subsystem
│   ├── generator.py            # ReportLab PDF compiler & JSON/CSV exporters
│   └── generated/              # Generated PDF storage directory
│
├── routes/                     # Application Routes
│   ├── api.py                  # Authenticated REST API endpoints
│   └── views.py                # Server-rendered templates (fallback & direct access)
│
├── templates/                  # Jinja2 HTML Templates (Production Ready)
├── static/                     # Static CSS & JavaScript assets
├── tests/                      # 28 Automated pytest unit and integration tests
├── docker/                     # Container configurations (Backend, Frontend, Nginx)
│   ├── Dockerfile.backend
│   ├── Dockerfile.frontend
│   └── nginx.conf
├── docker-compose.yml          # Multi-container orchestration (PostgreSQL, Redis, Backend, Frontend, ZAP, Celery)
├── requirements.txt            # Python production dependencies
├── .env.example                # Environment variable configuration template
├── .gitignore                  # Git ignore rules
└── app.py                      # Flask application factory
```

---

## 5. Setup & Installation Instructions

### Prerequisites
- Python 3.10+ (tested with Python 3.12.10 on Windows)
- Modern web browser (Chrome, Edge, Firefox, Safari)
- Optional: Node.js 18+ (for compiling the React frontend outside Docker)
- Optional: Docker & Docker Compose (for complete containerized stack)

---

### Method A: Immediate Local Run (Zero Configuration)

WEBFORTIFY is engineered to run immediately out-of-the-box using the built-in Flask server and SQLite persistence layer:

1. **Navigate to the Project Directory:**
   ```powershell
   cd C:\Users\sanjana\.gemini\antigravity\scratch\WEBFORTIFY
   ```

2. **Initialize Environment Variables:**
   ```powershell
   cp .env.example .env
   ```

3. **Run Database Initialization (Automatic on startup):**
   ```powershell
   python -c "from database import init_db; init_db()"
   ```
   *Default Admin Account created:*
   - **Username:** `admin`
   - **Password:** `Admin@12345`

4. **Launch the WEBFORTIFY Server:**
   ```powershell
   python app.py
   ```
   Open your browser to: **http://127.0.0.1:5000**

---

### Method B: Complete Multi-Container Stack (Docker Compose)

To run the entire enterprise stack with PostgreSQL 16, Redis, Celery, OWASP ZAP, Flask REST backend, and React frontend:

```bash
docker-compose up --build -d
```

This starts:
- **Frontend (React + Nginx):** `http://localhost:3000`
- **Backend (Flask REST API + SocketIO):** `http://localhost:5000`
- **PostgreSQL Database:** `localhost:5432`
- **Redis Message Broker:** `localhost:6379`
- **OWASP ZAP Daemon:** `localhost:8080`
- **Celery Worker & Celery Beat:** Background daemons

---

## 6. PostgreSQL Database Configuration

To use PostgreSQL instead of SQLite:

1. Create a PostgreSQL database and user:
   ```sql
   CREATE DATABASE webfortify;
   CREATE USER webfortify_user WITH ENCRYPTED PASSWORD 'securepassword';
   GRANT ALL PRIVILEGES ON DATABASE webfortify TO webfortify_user;
   ```

2. Apply the enterprise schema from `database/schema.sql`:
   ```bash
   psql -U webfortify_user -d webfortify -f database/schema.sql
   ```

3. Update `DATABASE_URL` in your `.env`:
   ```env
   DATABASE_URL=postgresql://webfortify_user:securepassword@localhost:5432/webfortify
   ```

---

## 7. OWASP ZAP Integration (Optional)

WEBFORTIFY operates completely independently with its internal multi-vector scanning engine. To optionally augment Advanced Scans with a local OWASP ZAP daemon:

1. Download [OWASP ZAP](https://www.zaproxy.org/download/).
2. Start ZAP in daemon mode with API enabled on port 8080:
   ```powershell
   zap.bat -daemon -port 8080 -config api.disablekey=true
   ```
3. During Advanced Scans, WEBFORTIFY queries `http://127.0.0.1:8080` and imports ZAP alerts automatically. If ZAP is offline, WEBFORTIFY seamlessly falls back to its built-in advanced multi-vector engine.

---

## 8. Integrated WEBFORTIFY GPT Configuration

1. To connect WEBFORTIFY GPT to OpenAI:
   - Set `OPENAI_API_KEY=sk-...` in `.env`, or configure it in the **Profile** page in the UI.
2. If no OpenAI key is configured, WEBFORTIFY GPT operates using its **intelligent offline cybersecurity knowledge base**, explaining findings, threats, and code remediations without external API dependencies.

---

## 9. Automated Testing

Run pytest across all 28 automated unit and integration tests:

```powershell
python -m pytest tests -v
```

### Verified Test Suite Coverage:
- `tests/test_api.py`: Public landing, authentication, SSRF blocking, metrics, AI completion, schedules, PDF report generation.
- `tests/test_extended_features.py`: Target website registration, Security Audit Logs tracking, Server-Sent Events (SSE) real-time streaming, Celery task definitions.
- `tests/test_live_flow.py`: Full end-to-end platform lifecycle from registration to scan, findings, score, and PDF generation.
- `tests/test_modules.py`: HTTP security headers checker, form CSRF token protection checker.
- `tests/test_scanner_pipeline.py`: Asynchronous multi-stage scanner worker pipeline execution.
- `tests/test_scorer.py`: Deterministic score deduction, floor zero, executive summary generation.
- `tests/test_validator.py`: Strict SSRF URL validation, loopback blocking (`127.0.0.1`, `localhost`), private RFC 1918 range blocking, cloud metadata (`169.254.169.254`) blocking, non-standard port blocking.

---

## 10. Core User Workflow

1. Open **WEBFORTIFY** landing page at `http://127.0.0.1:5000`.
2. Register an analyst account or sign in with `admin` / `Admin@12345`.
3. Navigate to **Website Scanner** (`/scan`).
4. Enter an authorized target (e.g. `https://example.com` or `http://testphp.vulnweb.com`).
5. Choose **Basic Scan** or **Advanced Scan**.
6. Check the authorization confirmation and click **START SECURITY SCAN**.
7. Watch real-time stage progress updates and findings stream live.
8. Review findings, severity, evidence, potential impact, and remediation recipes.
9. Click **Ask WEBFORTIFY GPT** on any finding for AI breakdown and code fixes.
10. Review historical drift and recurring schedules in **Security Monitoring** (`/monitoring`).
11. Download audit-grade PDF security reports from **Reports** (`/reports`).
12. Audit compliance and configure OpenAI credentials in **Profile** (`/profile`).
