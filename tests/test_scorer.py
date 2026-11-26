"""
Unit Tests for Security Scorer and Grade Calculation
"""

import pytest
from scanner.scorer import calculate_security_score, generate_executive_summary


def test_scorer_perfect_score():
    findings = []
    score, grade, counts = calculate_security_score(findings)
    assert score == 100
    assert grade == "A+"
    assert counts["critical"] == 0
    assert counts["high"] == 0


def test_scorer_deductions():
    findings = [
        {"severity": "Critical", "name": "SQL Injection"},
        {"severity": "High", "name": "Missing CSP"},
        {"severity": "Medium", "name": "Missing HSTS"},
        {"severity": "Low", "name": "Missing Referrer-Policy"}
    ]
    # Deductions: 25 + 15 + 8 + 3 = 51 => Score: 100 - 51 = 49 (Grade F)
    score, grade, counts = calculate_security_score(findings)
    assert score == 49
    assert grade == "F"
    assert counts["critical"] == 1
    assert counts["high"] == 1
    assert counts["medium"] == 1
    assert counts["low"] == 1


def test_scorer_floor_zero():
    # Many criticals
    findings = [{"severity": "Critical"} for _ in range(10)]
    score, grade, counts = calculate_security_score(findings)
    assert score == 0
    assert grade == "F"


def test_executive_summary_generation():
    summary = generate_executive_summary("https://target.com", 85, "A", {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0})
    assert "https://target.com" in summary
    assert "85/100" in summary
    assert "ELEVATED" in summary
