"""
WEBFORTIFY - Integrated WEBFORTIFY GPT AI Assistant Engine
Provides AI-powered cybersecurity consultations, vulnerability risk breakdowns,
practical remediation recipes, OWASP Top 10 guidance, and report explanations.
Integrates with OpenAI API with intelligent built-in cybersecurity knowledge fallback.
"""

import os
import json
import logging
import requests
from typing import Dict, Any, List, Optional
from config import Config
from database import (
    get_scan,
    get_finding_by_id,
    get_findings_by_scan,
    add_chat_message,
    get_chat_messages,
    create_conversation,
    get_conversation
)

logger = logging.getLogger("webfortify.assistant")

SYSTEM_PROMPT = """You are WEBFORTIFY GPT, an elite cybersecurity intelligence and application security assistant embedded within the WEBFORTIFY platform.
Your purpose is to help developers, system administrators, and security analysts understand vulnerabilities, evaluate business and technical risks, and implement robust defenses.

Key Directives:
1. Ground your analysis strictly in verified cybersecurity facts, CWE/OWASP frameworks, and any scan context provided.
2. Never hallucinate or claim you ran a live scan yourself. You interpret and explain real scan results and security concepts.
3. When explaining a detected vulnerability:
   - Explain what the issue is in plain, accessible language.
   - Explain the realistic threat model and why it is dangerous to the organization.
   - Provide concrete, copy-pasteable remediation code or configuration directives (e.g., Nginx, Apache, Python Flask, Node.js, PHP, .htaccess).
   - Detail preventative steps in the Software Development Life Cycle (SDLC).
4. For general security questions, explain OWASP Top 10, cryptographic best practices, and secure architecture clearly and authoritatively.
5. Maintain a professional, educational, and defense-first tone. Format responses with clean Markdown, headers, bullet points, and syntax-highlighted code blocks.
"""

# Rich knowledge base for offline / fallback mode
CYBER_KNOWLEDGE_BASE = {
    "hsts": {
        "title": "HTTP Strict Transport Security (HSTS)",
        "explanation": "HSTS is an HTTP response header that enforces secure HTTPS connections between browsers and your server, completely preventing downgrade attacks (SSL Stripping).",
        "danger": "Without HSTS, attackers on public Wi-Fi or compromised routers can intercept initial HTTP requests and redirect users to unencrypted spoofed pages or strip TLS, intercepting passwords and session tokens.",
        "remediation": "Add the Strict-Transport-Security header to your reverse proxy or web server configuration:\n\n```nginx\n# Nginx\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n```\n\n```apache\n# Apache (.htaccess or httpd.conf)\nHeader always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n```",
        "cwe": "CWE-319",
        "owasp": "A05:2021 - Security Misconfiguration"
    },
    "csp": {
        "title": "Content Security Policy (CSP)",
        "explanation": "Content Security Policy (CSP) restricts the resources (scripts, styles, images) that the browser is permitted to load for a given page, providing strong mitigation against Cross-Site Scripting (XSS) and data injection.",
        "danger": "Without CSP, any stored or reflected XSS flaw allows arbitrary malicious JavaScript execution in the user's browser, leading to session theft, credential harvesting, or unauthorized actions.",
        "remediation": "Define a strict Content-Security-Policy header restricting script execution to authorized domains and disallowing inline scripts without nonces:\n\n```nginx\n# Nginx\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none';\" always;\n```",
        "cwe": "CWE-79",
        "owasp": "A05:2021 - Security Misconfiguration"
    },
    "x_frame_options": {
        "title": "Clickjacking & X-Frame-Options",
        "explanation": "The X-Frame-Options or CSP frame-ancestors directive prevents your website from being embedded inside `<frame>`, `<iframe>`, or `<object>` elements on foreign domains.",
        "danger": "Without frame restrictions, attackers can load your application in a transparent iframe beneath an enticing decoy button (Clickjacking), tricking logged-in users into making unintended fund transfers, deleting accounts, or changing passwords.",
        "remediation": "Instruct browsers never to render your pages inside iframes:\n\n```nginx\n# Nginx\nadd_header X-Frame-Options \"DENY\" always;\n# Or modern CSP:\nadd_header Content-Security-Policy \"frame-ancestors 'none';\" always;\n```",
        "cwe": "CWE-1021",
        "owasp": "A05:2021 - Security Misconfiguration"
    },
    "cookie": {
        "title": "Insecure Cookie Attributes (HttpOnly / Secure / SameSite)",
        "explanation": "Session cookies must be fortified with security attributes: `Secure` ensures cookies are transmitted solely over TLS; `HttpOnly` blocks JavaScript from reading `document.cookie`; `SameSite=Lax/Strict` prevents cross-site request forgery.",
        "danger": "Missing `HttpOnly` allows XSS payloads to steal session cookies. Missing `Secure` exposes session tokens across plain HTTP MitM. Missing `SameSite` exposes users to CSRF session hijacking.",
        "remediation": "Configure your application framework to set secure cookie flags by default:\n\n```python\n# Python Flask\napp.config.update(\n    SESSION_COOKIE_SECURE=True,\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SAMESITE='Lax'\n)\n```",
        "cwe": "CWE-614 / CWE-1004",
        "owasp": "A05:2021 - Security Misconfiguration"
    },
    "sqli": {
        "title": "SQL Injection (SQLi)",
        "explanation": "SQL Injection occurs when untrusted user input is directly concatenated into database query strings instead of utilizing parameterized queries or object-relational mapping (ORM).",
        "danger": "An attacker can bypass authentication, dump entire databases containing sensitive user data and credentials, modify or delete database tables, and in some configurations execute commands on the underlying operating system.",
        "remediation": "Always use parameterized statements and prepared queries. Never construct raw SQL strings:\n\n```python\n# Python SQLite / PostgreSQL (VULNERABLE)\n# cursor.execute(f\"SELECT * FROM users WHERE username = '{username}'\")\n\n# SECURE (Parameterized):\ncursor.execute(\"SELECT * FROM users WHERE username = ?\", (username,))\n```",
        "cwe": "CWE-89",
        "owasp": "A03:2021 - Injection"
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS)",
        "explanation": "XSS arises when an application includes unvalidated and unescaped user data in a generated web page that is rendered in another user's browser.",
        "danger": "Attackers can execute arbitrary JavaScript in the victim's session, hijack active accounts, redirect victims to phishing pages, or tamper with website appearance and behavior.",
        "remediation": "Contextually encode all user-supplied input before rendering it in HTML, JavaScript, or CSS contexts. Use template engines that auto-escape by default (like Jinja2, React JSX) and enforce a strict Content Security Policy.",
        "cwe": "CWE-79",
        "owasp": "A03:2021 - Injection"
    },
    "csrf": {
        "title": "Cross-Site Request Forgery (CSRF)",
        "explanation": "CSRF forces an end user to execute unwanted actions on a web application in which they are currently authenticated.",
        "danger": "Without anti-CSRF tokens, a malicious external site can trick a victim's browser into submitting state-changing POST requests (e.g., changing email or password) using the victim's authenticated session cookies.",
        "remediation": "Implement unique, cryptographically random Anti-CSRF tokens for all state-changing HTTP requests (POST, PUT, DELETE) and configure `SameSite=Lax` on session cookies.",
        "cwe": "CWE-352",
        "owasp": "A01:2021 - Broken Access Control"
    },
    "ssrf": {
        "title": "Server-Side Request Forgery (SSRF)",
        "explanation": "SSRF occurs when a web application fetches a remote resource without strictly validating the user-supplied destination URL.",
        "danger": "Attackers can coerce the backend server into sending requests to loopback interfaces, internal microservices (RFC 1918), and cloud metadata services (e.g., `http://169.254.169.254`), harvesting IAM role credentials and pivoting into internal networks.",
        "remediation": "Resolve destination hostnames to IP addresses before initiating connections; block loopback (`127.0.0.0/8`), private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and metadata services (`169.254.169.254`). Disable unused protocols (file://, gopher://).",
        "cwe": "CWE-918",
        "owasp": "A10:2021 - Server-Side Request Forgery"
    }
}


def _generate_fallback_response(user_query: str, finding_context: Optional[Dict[str, Any]] = None, scan_context: Optional[Dict[str, Any]] = None) -> str:
    """Intelligent fallback cybersecurity expert response when OpenAI API is not configured or offline."""
    query_lower = user_query.lower()

    # If context about a specific finding is provided
    if finding_context:
        fname = finding_context.get("name", "Vulnerability Finding")
        sev = finding_context.get("severity", "Medium")
        category = finding_context.get("category", "Web Security")
        aff_url = finding_context.get("affected_url", "Target component")
        evidence = finding_context.get("evidence", "Detected during automated scan.")
        impact = finding_context.get("impact", "Potential security exposure.")
        remed = finding_context.get("remediation", "Apply defensive configuration.")
        prevention = finding_context.get("prevention", "Follow secure SDLC guidelines.")
        cwe = finding_context.get("cwe_id", "N/A")
        owasp = finding_context.get("owasp_category", "N/A")

        return f"""### WEBFORTIFY Security Analysis: {fname}

**Severity:** `{sev}` | **Classification:** `{finding_context.get('finding_type', 'Confirmed').capitalize()}` | **Mapping:** {cwe} ({owasp})

---

#### 1. Technical Vulnerability Breakdown
The security assessment identified **{fname}** affecting `{aff_url}`. 

**Root Cause:**
{finding_context.get('description', 'This security issue arises when defensive configurations or input sanitization mechanisms are absent.')}

**Observed Evidence:**
> `{evidence}`

---

#### 2. Risk & Real-World Threat Scenario
{impact}
- **Impact Level:** With a **{sev}** severity classification, this flaw creates an attack surface that could be leveraged by opportunistic or targeted threat actors.
- **Exposure:** Affected component `{aff_url}` does not enforce the necessary defensive boundary.

---

#### 3. Recommended Remediation & Code Fix
To eliminate this vulnerability, implement the following remediation:

{remed}

---

#### 4. Prevention & SDLC Best Practices
{prevention}

*Need guidance implementing this fix in a specific framework (e.g. Django, Express, Nginx)? Ask follow-up questions below!*
"""

    # If context about a scan report is provided
    if scan_context:
        target = scan_context.get("target_url", "Target Website")
        score = scan_context.get("security_score", 100)
        grade = scan_context.get("security_grade", "A+")
        crit = scan_context.get("critical_count", 0)
        high = scan_context.get("high_count", 0)
        med = scan_context.get("medium_count", 0)
        low = scan_context.get("low_count", 0)
        total = scan_context.get("total_findings", 0)

        return f"""### WEBFORTIFY GPT Executive Scan Summary

**Target Domain:** `{target}`  
**Overall Security Score:** **{score}/100 (Grade {grade})**  
**Total Vulnerability Findings:** **{total}** (`{crit}` Critical, `{high}` High, `{med}` Medium, `{low}` Low)

---

#### Key Security Assessment Insights:
1. **Security Posture Overview:**
   Your website achieved an overall security rating of **{grade}** ({score}/100). {'The application exhibits strong baseline defense, but requires specific hardening.' if score >= 70 else 'The application exhibits significant security risks that should be prioritized for remediation.'}

2. **Prioritized Action Plan:**
   - {'**Immediate Action Required:** Address the critical and high-severity findings right away to mitigate imminent threat exposure.' if (crit > 0 or high > 0) else '**Hardening Step:** Resolve medium and low-risk defensive configuration oversights.'}
   - Verify HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options).
   - Ensure all session cookies feature `Secure`, `HttpOnly`, and `SameSite` flags.
   - Restrict public exposure of diagnostic endpoints and metadata files (.git, .env, robots.txt).

You can ask me to explain any specific finding from this scan by clicking **Ask WEBFORTIFY GPT** next to that finding!
"""

    # General security queries mapped to knowledge base
    topic_keywords = {
        "sqli": ["sql", "sqli", "sql injection"],
        "xss": ["xss", "cross-site scripting", "script injection"],
        "csrf": ["csrf", "cross-site request", "xsrf"],
        "hsts": ["hsts", "strict-transport-security", "strict transport"],
        "csp": ["csp", "content-security-policy", "content security policy"],
        "x_frame_options": ["clickjacking", "x-frame-options", "iframe", "frame-ancestors"],
        "cookie": ["cookie", "httponly", "samesite", "secure flag"],
        "ssrf": ["ssrf", "server-side request forgery"]
    }

    for topic, keywords in topic_keywords.items():
        if any(kw in query_lower for kw in keywords):
            data = CYBER_KNOWLEDGE_BASE[topic]
            return f"""### WEBFORTIFY Knowledge Base: {data['title']}

**Classification:** {data['cwe']} | {data['owasp']}

---

#### What is it?
{data['explanation']}

#### Why is this dangerous?
{data['danger']}

#### Practical Remediation Steps:
{data['remediation']}

---
*Feel free to ask follow-up questions or paste your configuration for verification.*
"""

    # OWASP Top 10 general question
    if "owasp" in query_lower:
        return """### OWASP Top 10 (2021) Web Security Standards

The **OWASP Top 10** represents the standard awareness document for developers and web application security:

1. **A01:2021 – Broken Access Control:** Failures to enforce permissions, allowing users to view or alter data outside their authorized scope.
2. **A02:2021 – Cryptographic Failures:** Exposure of sensitive data due to weak or missing encryption (e.g., plain HTTP, deprecated TLS ciphers).
3. **A03:2021 – Injection:** SQL, NoSQL, OS Command, and Cross-Site Scripting (XSS) where hostile data is executed as part of a command.
4. **A04:2021 – Insecure Design:** Architectural flaws and missing threat modeling.
5. **A05:2021 – Security Misconfiguration:** Missing defensive HTTP headers, unnecessary enabled features, default accounts.
6. **A06:2021 – Vulnerable and Outdated Components:** Running software libraries with known unpatched CVEs.
7. **A07:2021 – Identification and Authentication Failures:** Weak password policies, missing brute-force defense, credential stuffing vulnerabilities.
8. **A08:2021 – Software and Data Integrity Failures:** Unsigned updates, untrusted deserialization, insecure CI/CD pipelines.
9. **A09:2021 – Security Logging and Monitoring Failures:** Insufficient audit trails allowing breaches to go undetected.
10. **A10:2021 – Server-Side Request Forgery (SSRF):** Backend server coerced into requesting internal or metadata endpoints.

Ask me about any specific OWASP category to learn more!
"""

    # Default informative assistant response
    return f"""Hello! I am **WEBFORTIFY GPT**, your dedicated cybersecurity intelligence assistant.

I can assist you with:
- **Explaining scan findings:** Break down what a vulnerability means and its real-world impact.
- **Providing remediation code:** Exact configuration directives for Nginx, Apache, Python, Express, PHP, and more.
- **OWASP Top 10 Guidance:** In-depth explanation of injection vectors, access control flaws, and SSRF defense.
- **Security Architecture:** Hardening HTTP headers, cookies, TLS certificates, and input validation.

To analyze a specific finding from your scans, navigate to the **Vulnerability Analysis** tab and click **"Ask WEBFORTIFY GPT"**, or ask your security question directly!
"""


class WEBFORTIFYGPTAssistant:
    """Manages chat requests with OpenAI API and provides knowledge fallback."""

    def __init__(self):
        self.default_model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")

    def _get_api_key(self, user: Optional[Dict[str, Any]] = None) -> Optional[str]:
        if user and user.get("openai_api_key"):
            return user["openai_api_key"].strip()
        env_key = os.environ.get("OPENAI_API_KEY", "").strip()
        return env_key if env_key else None

    def process_chat(
        self,
        conversation_id: str,
        user_message: str,
        user: Dict[str, Any],
        finding_id: Optional[int] = None,
        scan_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Processes a chat query, persists message history, calls OpenAI API if available,
        or uses the expert cybersecurity knowledge engine as a reliable fallback.
        """
        # Save user message to DB
        meta = {}
        if finding_id:
            meta["finding_id"] = finding_id
        if scan_id:
            meta["scan_id"] = scan_id

        add_chat_message(conversation_id, "user", user_message, context_meta=meta)

        # Retrieve finding or scan context if referenced
        finding_ctx = None
        scan_ctx = None
        if finding_id:
            finding_ctx = get_finding_by_id(finding_id, user_id=user["id"])
        if scan_id:
            scan_ctx = get_scan(scan_id, user_id=user["id"])

        api_key = self._get_api_key(user)
        assistant_reply = ""
        source = "builtin_knowledge_engine"

        if api_key:
            try:
                # Prepare conversation history for OpenAI API
                messages = [{"role": "system", "content": SYSTEM_PROMPT}]

                # Inject scan/finding context into system prompt
                context_additions = []
                if scan_ctx:
                    context_additions.append(
                        f"CURRENT SCAN CONTEXT:\nTarget: {scan_ctx.get('target_url')}\n"
                        f"Score: {scan_ctx.get('security_score')}/100 ({scan_ctx.get('security_grade')})\n"
                        f"Findings: {scan_ctx.get('total_findings')} total ({scan_ctx.get('critical_count')} critical, {scan_ctx.get('high_count')} high)"
                    )
                if finding_ctx:
                    context_additions.append(
                        f"CURRENT VULNERABILITY CONTEXT:\nName: {finding_ctx.get('name')}\n"
                        f"Severity: {finding_ctx.get('severity')}\nCategory: {finding_ctx.get('category')}\n"
                        f"Affected URL: {finding_ctx.get('affected_url')}\nEvidence: {finding_ctx.get('evidence')}\n"
                        f"Impact: {finding_ctx.get('impact')}\nRemediation: {finding_ctx.get('remediation')}"
                    )

                if context_additions:
                    messages.append({
                        "role": "system",
                        "content": "\n\n".join(context_additions)
                    })

                # Fetch past messages (last 10)
                history = get_chat_messages(conversation_id)
                for h in history[-10:]:
                    messages.append({
                        "role": "user" if h["role"] == "user" else "assistant",
                        "content": h["content"]
                    })

                # Call OpenAI API via requests
                headers = {
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json"
                }
                payload = {
                    "model": self.default_model,
                    "messages": messages,
                    "temperature": 0.3,
                    "max_tokens": 1200
                }

                resp = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=25.0
                )

                if resp.status_code == 200:
                    data = resp.json()
                    assistant_reply = data["choices"][0]["message"]["content"]
                    source = "openai_cloud"
                else:
                    logger.warning(f"OpenAI API responded with status {resp.status_code}: {resp.text}")
                    assistant_reply = _generate_fallback_response(user_message, finding_ctx, scan_ctx)
                    source = "builtin_fallback_api_error"

            except Exception as e:
                logger.error(f"Error querying OpenAI API: {e}", exc_info=True)
                assistant_reply = _generate_fallback_response(user_message, finding_ctx, scan_ctx)
                source = "builtin_fallback_network_error"
        else:
            # Clean expert fallback
            assistant_reply = _generate_fallback_response(user_message, finding_ctx, scan_ctx)
            source = "builtin_knowledge_engine"

        # Save assistant message to DB
        reply_meta = {"source": source}
        add_chat_message(conversation_id, "assistant", assistant_reply, context_meta=reply_meta)

        return {
            "conversation_id": conversation_id,
            "role": "assistant",
            "content": assistant_reply,
            "source": source
        }


# Singleton instance
webfortify_assistant = WEBFORTIFYGPTAssistant()
