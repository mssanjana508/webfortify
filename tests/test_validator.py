"""
Unit Tests for URL Validation and SSRF Protection Module
"""

import pytest
from unittest.mock import patch
import socket
from scanner.validator import validate_target_url, is_ip_restricted


def test_ip_restriction_private_ranges():
    # RFC 1918 Private Ranges
    assert is_ip_restricted("10.0.0.1") is True
    assert is_ip_restricted("10.255.255.255") is True
    assert is_ip_restricted("172.16.0.1") is True
    assert is_ip_restricted("172.31.255.255") is True
    assert is_ip_restricted("192.168.1.1") is True
    assert is_ip_restricted("192.168.0.254") is True


def test_ip_restriction_loopback_and_metadata():
    # Loopback
    assert is_ip_restricted("127.0.0.1") is True
    assert is_ip_restricted("127.1.2.3") is True
    assert is_ip_restricted("::1") is True

    # Cloud Metadata (AWS/GCP/Azure)
    assert is_ip_restricted("169.254.169.254") is True
    assert is_ip_restricted("169.254.0.1") is True

    # Public IP
    assert is_ip_restricted("8.8.8.8") is False
    assert is_ip_restricted("93.184.216.34") is False


def test_validate_target_url_invalid_schemes():
    is_valid, _, err = validate_target_url("file:///etc/passwd")
    assert is_valid is False
    assert "Unsupported protocol" in err

    is_valid, _, err = validate_target_url("ftp://example.com")
    assert is_valid is False
    assert "Unsupported protocol" in err

    is_valid, _, err = validate_target_url("gopher://example.com")
    assert is_valid is False


def test_validate_target_url_localhost_blocking():
    is_valid, _, err = validate_target_url("http://localhost:8080")
    assert is_valid is False
    assert "SSRF Protection" in err

    is_valid, _, err = validate_target_url("http://127.0.0.1/admin")
    assert is_valid is False
    assert "SSRF Protection" in err


def test_validate_target_url_blocked_ports():
    is_valid, _, err = validate_target_url("http://example.com:22")
    assert is_valid is False
    assert "Port 22 is restricted" in err

    is_valid, _, err = validate_target_url("http://example.com:3306")
    assert is_valid is False
    assert "Port 3306 is restricted" in err


def test_validate_target_url_valid_target():
    # Mock DNS resolution to public IP 93.184.216.34 (example.com)
    mock_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]
    with patch("socket.getaddrinfo", return_value=mock_addr):
        is_valid, norm, err = validate_target_url("https://example.com")
        assert is_valid is True
        assert norm == "https://example.com/"
        assert err is None
