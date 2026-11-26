"""
WEBFORTIFY GPT - PDF Vulnerability Assessment Report Generator
Compiles comprehensive, professional, audit-grade PDF security reports using ReportLab.
Includes executive summaries, vulnerability statistics, finding breakdowns, technical evidence,
impact analyses, remediation guidance, prevention steps, and compliance verdicts.
"""

import os
import csv
import json
import io
from typing import Dict, Any, List
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch

from config import Config
from scanner.scorer import generate_executive_summary


def get_severity_color(sev: str) -> colors.HexColor:
    s = str(sev).capitalize()
    if s == "Critical":
        return colors.HexColor("#EF4444")  # Red
    elif s == "High":
        return colors.HexColor("#F97316")  # Orange
    elif s == "Medium":
        return colors.HexColor("#F59E0B")  # Amber
    elif s == "Low":
        return colors.HexColor("#10B981")  # Emerald
    else:
        return colors.HexColor("#06B6D4")  # Cyan


def generate_pdf_report(scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    """
    Generates an executive PDF security report for a completed scan and saves it to the reports folder.
    Returns the absolute path to the generated PDF.
    """
    os.makedirs(Config.REPORTS_DIR, exist_ok=True)
    scan_id = scan.get("id", "UNKNOWN_SCAN")
    pdf_filename = f"{scan_id}_Security_Report.pdf"
    output_path = os.path.join(Config.REPORTS_DIR, pdf_filename)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom typography
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=colors.HexColor("#0F172A")
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        textColor=colors.HexColor("#0284C7")
    )
    tagline_style = ParagraphStyle(
        "DocTagline",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#64748B")
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12.5,
        textColor=colors.HexColor("#1E293B")
    )
    meta_key_style = ParagraphStyle(
        "MetaKey",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#334155")
    )
    evidence_style = ParagraphStyle(
        "EvidenceText",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#0F172A")
    )

    story = []

    # 1. Header Banner with WEBFORTIFY GPT branding
    story.append(Paragraph("WEBFORTIFY GPT", title_style))
    story.append(Paragraph("Intelligent Web Application Security Testing & Vulnerability Assessment Platform", subtitle_style))
    story.append(Paragraph("Tagline: Your Intelligent Partner in Web Security &bull; Detect vulnerabilities. Understand risks. Secure your digital world.", tagline_style))
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284C7"), spaceAfter=12))

    # 2. Metadata Summary Table
    score = scan.get("security_score", 100)
    grade = scan.get("security_grade", "A+")
    target_url = scan.get("target_url", "N/A")
    started_at = scan.get("started_at", "N/A")
    duration = scan.get("scan_duration", 0.0)
    scan_mode = scan.get("scan_mode", "passive").capitalize()
    engine_name = scan.get("scanner_engine", "WEBFORTIFY Built-in Core Scanner")

    meta_data = [
        [
            Paragraph("Scan ID:", meta_key_style), Paragraph(f"<b>{scan_id}</b>", body_style),
            Paragraph("Target Website:", meta_key_style), Paragraph(f"<a href='{target_url}'>{target_url}</a>", body_style)
        ],
        [
            Paragraph("Audit Date:", meta_key_style), Paragraph(str(started_at)[:19].replace("T", " "), body_style),
            Paragraph("Scan Configuration:", meta_key_style), Paragraph(f"<b>{scan_mode} Scan</b>", body_style)
        ],
        [
            Paragraph("Execution Duration:", meta_key_style), Paragraph(f"{duration}s", body_style),
            Paragraph("Scanning Engine:", meta_key_style), Paragraph(f"{engine_name}", body_style)
        ],
        [
            Paragraph("Security Score:", meta_key_style), Paragraph(f"<b>{score}/100</b>", body_style),
            Paragraph("Risk Grade:", meta_key_style), Paragraph(f"<b>{grade}</b>", body_style)
        ]
    ]

    meta_table = Table(meta_data, colWidths=[1.2 * inch, 2.4 * inch, 1.3 * inch, 2.3 * inch])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ("PADDING", (0, 0), (-1, -1), 4.5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))

    # 3. Executive Summary
    story.append(Paragraph("1. Executive Summary & Risk Assessment", h2_style))
    counts = {
        "critical": scan.get("critical_count", 0),
        "high": scan.get("high_count", 0),
        "medium": scan.get("medium_count", 0),
        "low": scan.get("low_count", 0),
        "info": scan.get("info_count", 0)
    }
    exec_text = generate_executive_summary(target_url, score, grade, counts)
    story.append(Paragraph(exec_text, body_style))
    story.append(Spacer(1, 12))

    # 4. Vulnerability Statistics Matrix
    story.append(Paragraph("2. Vulnerability Severity Distribution", h2_style))
    stats_data = [
        ["Severity Level", "Findings Count", "Impact Weight", "Remediation Urgency"],
        ["Critical", str(counts["critical"]), "25 pts deduction", "Immediate (Within 24 Hours)"],
        ["High", str(counts["high"]), "15 pts deduction", "High Priority (Within 7 Days)"],
        ["Medium", str(counts["medium"]), "8 pts deduction", "Scheduled (Next Release Cycle)"],
        ["Low", str(counts["low"]), "3 pts deduction", "Best Practice Hardening"],
        ["Informational", str(counts["info"]), "0 pts", "Review For Reference"]
    ]
    stats_table = Table(stats_data, colWidths=[1.6 * inch, 1.4 * inch, 1.5 * inch, 2.7 * inch])
    stats_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("PADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("BACKGROUND", (0, 1), (0, 1), colors.HexColor("#FEE2E2")),
        ("BACKGROUND", (0, 2), (0, 2), colors.HexColor("#FFEDD5")),
        ("BACKGROUND", (0, 3), (0, 3), colors.HexColor("#FEF3C7")),
        ("BACKGROUND", (0, 4), (0, 4), colors.HexColor("#D1FAE5")),
        ("BACKGROUND", (0, 5), (0, 5), colors.HexColor("#CFFAFE")),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 14))

    # 5. Detailed Vulnerability Findings
    story.append(Paragraph(f"3. Detailed Vulnerability Findings ({len(findings)} Total)", h2_style))

    if not findings:
        story.append(Paragraph("No vulnerabilities or security weaknesses were identified during this assessment.", body_style))
    else:
        for i, f in enumerate(findings, 1):
            sev = f.get("severity", "Low")
            sev_color = get_severity_color(sev)
            ftype = f.get("finding_type", "confirmed").capitalize()

            finding_header = [
                [
                    Paragraph(f"<b>#{i}. {f.get('name', 'Vulnerability')}</b> &nbsp;<font color='#64748B'>[{ftype}]</font>", ParagraphStyle(
                        "FH", parent=body_style, fontName="Helvetica-Bold", fontSize=9.5, textColor=colors.HexColor("#0F172A")
                    )),
                    Paragraph(f"<font color='{sev_color.hexval()}'><b>{sev.upper()}</b></font>", ParagraphStyle(
                        "FSev", parent=body_style, fontName="Helvetica-Bold", alignment=2
                    ))
                ]
            ]
            f_hdr_table = Table(finding_header, colWidths=[5.6 * inch, 1.6 * inch])
            f_hdr_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1F5F9")),
                ("PADDING", (0, 0), (-1, -1), 3.5),
                ("LINEBELOW", (0, 0), (-1, -1), 1.5, sev_color),
            ]))

            detail_rows = [
                [Paragraph("<b>Category:</b>", meta_key_style), Paragraph(f"{f.get('category', 'General')} | {f.get('owasp_category', '')} ({f.get('cwe_id', '')})", body_style)],
                [Paragraph("<b>Affected Component:</b>", meta_key_style), Paragraph(f.get("affected_url", "N/A"), body_style)],
                [Paragraph("<b>Description:</b>", meta_key_style), Paragraph(f.get("description", "N/A"), body_style)],
                [Paragraph("<b>Technical Evidence:</b>", meta_key_style), Paragraph(f.get("evidence", "None"), evidence_style)],
                [Paragraph("<b>Potential Impact:</b>", meta_key_style), Paragraph(f.get("impact", "N/A"), body_style)],
                [Paragraph("<b>Recommended Fix:</b>", meta_key_style), Paragraph(f.get("remediation", "N/A"), body_style)],
                [Paragraph("<b>Prevention Steps:</b>", meta_key_style), Paragraph(f.get("prevention", "Follow secure SDLC guidelines."), body_style)],
            ]

            detail_table = Table(detail_rows, colWidths=[1.5 * inch, 5.7 * inch])
            detail_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FFFFFF")),
                ("PADDING", (0, 0), (-1, -1), 3.5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#F1F5F9")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
            ]))

            finding_block = KeepTogether([
                f_hdr_table,
                detail_table,
                Spacer(1, 8)
            ])
            story.append(finding_block)

    # 6. Final Security Assessment & Methodology
    story.append(Spacer(1, 10))
    story.append(Paragraph("4. Methodology & Scope Limitation Notice", h2_style))
    disclaimer_text = (
        "WEBFORTIFY GPT automated security assessments utilize evidence-based, safe, and non-destructive "
        "passive analysis, HTTP header validation, TLS configuration evaluation, and safe parameter canary probing. "
        "This evaluation serves as an empirical security baseline. Comprehensive security assurance requires "
        "periodic in-depth penetration testing, source code auditing, and adherence to defense-in-depth principles."
    )
    story.append(Paragraph(disclaimer_text, body_style))
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
    story.append(Paragraph("Report compiled automatically by WEBFORTIFY GPT Platform &bull; Strictly Confidential", ParagraphStyle(
        "FooterConfidential", parent=body_style, fontSize=7.5, textColor=colors.HexColor("#64748B"), alignment=1
    )))

    doc.build(story)
    return output_path


def export_scan_json(scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    """Exports complete scan metadata and findings as formatted JSON string."""
    payload = {
        "platform": "WEBFORTIFY GPT",
        "version": "2.0.0",
        "scan": scan,
        "findings_count": len(findings),
        "findings": findings
    }
    return json.dumps(payload, indent=2)


def export_scan_csv(scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    """Exports findings as CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Scan ID", "Target URL", "Severity", "Finding Type", "Vulnerability Name",
        "Category", "OWASP Category", "CWE ID", "Affected URL",
        "Evidence", "Impact", "Remediation", "Prevention"
    ])

    scan_id = scan.get("id", "")
    target = scan.get("target_url", "")

    for f in findings:
        writer.writerow([
            scan_id,
            target,
            f.get("severity", ""),
            f.get("finding_type", ""),
            f.get("name", ""),
            f.get("category", ""),
            f.get("owasp_category", ""),
            f.get("cwe_id", ""),
            f.get("affected_url", ""),
            f.get("evidence", ""),
            f.get("impact", ""),
            f.get("remediation", ""),
            f.get("prevention", "")
        ])

    return output.getvalue()
