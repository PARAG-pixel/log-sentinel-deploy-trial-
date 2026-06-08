"""
Tests for backend.sanitizer module.

This module validates input sanitization routines that protect
SentinelAI from path traversal, XSS, SQL injection, shell injection,
and malformed IP addresses.
"""

import sys
import os
import logging
from typing import List

# ---------------------------------------------------------------------------
# Path setup — ensure the backend package is importable regardless of the
# working directory from which pytest is invoked.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest

from backend.sanitizer import (
    sanitize_filename,
    sanitize_log_query,
    validate_ip_address,
    sanitize_log_content,
    sanitize_username,
)

logger: logging.Logger = logging.getLogger(__name__)


# ── Filename Sanitization ─────────────────────────────────────────────────


class TestSanitizeFilename:
    """Tests for the sanitize_filename utility."""

    def test_sanitize_filename_valid(self) -> None:
        """Normal filenames should pass through unchanged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a valid filename is rejected or altered.
        """
        valid_names: List[str] = [
            "access.log",
            "server_2024-01-15.log",
            "report_final_v2.csv",
            "my-logfile.txt",
        ]
        for name in valid_names:
            result: str = sanitize_filename(name)
            logger.info("sanitize_filename(%r) → %r", name, result)
            assert result == name, f"Expected '{name}' to pass through unchanged"

    def test_sanitize_filename_malicious(self) -> None:
        """Filenames with path-traversal sequences, null bytes, or special
        characters must be rejected with a ``ValueError``.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a malicious filename does NOT raise ValueError.
        """
        malicious_names: List[str] = [
            "../../../etc/passwd",
            "..\\windows\\system32\\config",
            "file\x00name.log",
            "file;rm -rf /.log",
            "file|cat /etc/shadow.log",
        ]
        for name in malicious_names:
            logger.info("Testing malicious filename: %r", name)
            with pytest.raises(ValueError):
                sanitize_filename(name)


# ── Log Query Sanitization ────────────────────────────────────────────────


class TestSanitizeLogQuery:
    """Tests for the sanitize_log_query utility."""

    def test_sanitize_log_query_xss(self) -> None:
        """XSS payloads embedded in queries must be stripped.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the XSS payload survives sanitization.
        """
        query: str = "<script>alert('xss')</script>"
        result: str = sanitize_log_query(query)
        logger.info("XSS sanitization result: %r", result)
        assert "<script>" not in result.lower(), "XSS script tag was not stripped"
        assert "alert" not in result.lower() or "<script>" not in result.lower()

    def test_sanitize_log_query_sql_injection(self) -> None:
        """SQL injection fragments must be neutralized.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If dangerous SQL keywords remain intact.
        """
        query: str = "'; DROP TABLE users; --"
        result: str = sanitize_log_query(query)
        logger.info("SQL-injection sanitization result: %r", result)
        assert "DROP TABLE" not in result.upper(), "SQL injection not neutralized"

    def test_sanitize_log_query_shell_injection(self) -> None:
        """Shell command injection must be neutralized.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If shell metacharacters survive sanitization.
        """
        query: str = "; rm -rf /"
        result: str = sanitize_log_query(query)
        logger.info("Shell-injection sanitization result: %r", result)
        assert ";" not in result, "Shell metacharacter not stripped"

    def test_sanitize_log_query_clean(self) -> None:
        """Clean, normal queries must pass through unchanged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a clean query is altered by sanitization.
        """
        clean_queries: List[str] = [
            "error 404",
            "user login failed",
            "timeout connection",
            "INFO 2024-01-15",
        ]
        for query in clean_queries:
            result: str = sanitize_log_query(query)
            logger.info("Clean query: %r → %r", query, result)
            assert result == query, f"Clean query '{query}' was modified"


# ── IP Address Validation ─────────────────────────────────────────────────


class TestValidateIpAddress:
    """Tests for the validate_ip_address utility."""

    def test_validate_ip_valid_ipv4(self) -> None:
        """Valid IPv4 addresses must be accepted.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a valid IPv4 address is rejected.
        """
        valid_ips: List[str] = ["192.168.1.1", "10.0.0.1", "255.255.255.255"]
        for ip in valid_ips:
            result: bool = validate_ip_address(ip)
            logger.info("validate_ip_address(%r) → %s", ip, result)
            assert result is True, f"Valid IPv4 '{ip}' was rejected"

    def test_validate_ip_valid_ipv6(self) -> None:
        """Valid IPv6 addresses must be accepted.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a valid IPv6 address is rejected.
        """
        valid_ips: List[str] = ["::1", "2001:db8::1"]
        for ip in valid_ips:
            result: bool = validate_ip_address(ip)
            logger.info("validate_ip_address(%r) → %s", ip, result)
            assert result is True, f"Valid IPv6 '{ip}' was rejected"

    def test_validate_ip_invalid(self) -> None:
        """Invalid IP strings must be rejected.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If an invalid IP is accepted.
        """
        invalid_ips: List[str] = ["999.999.999.999", "not-an-ip", ""]
        for ip in invalid_ips:
            result: bool = validate_ip_address(ip)
            logger.info("validate_ip_address(%r) → %s", ip, result)
            assert result is False, f"Invalid IP '{ip}' was accepted"


# ── Log Content Sanitization ──────────────────────────────────────────────


class TestSanitizeLogContent:
    """Tests for the sanitize_log_content utility."""

    def test_sanitize_log_content(self) -> None:
        """Dangerous patterns in raw log text must be stripped.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If dangerous content survives sanitization.
        """
        dangerous_content: str = (
            '2024-01-15 ERROR <script>alert("xss")</script> '
            "User attempted login from 10.0.0.1\x00"
        )
        result: str = sanitize_log_content(dangerous_content)
        logger.info("Sanitized log content: %r", result)
        assert "<script>" not in result.lower(), "Script tag survived sanitization"
        assert "\x00" not in result, "Null byte survived sanitization"


# ── Username Sanitization ─────────────────────────────────────────────────


class TestSanitizeUsername:
    """Tests for the sanitize_username utility."""

    def test_sanitize_username_valid(self) -> None:
        """Valid usernames with alphanumeric characters, underscores, or hyphens should pass."""
        valid_usernames: List[str] = [
            "parag",
            "ALIZA",
            "john_dev",
            "mike-ops",
            "user_123",
        ]
        for name in valid_usernames:
            result: str = sanitize_username(name)
            logger.info("sanitize_username(%r) → %r", name, result)
            assert result == name, f"Expected '{name}' to pass through"

    def test_sanitize_username_invalid(self) -> None:
        """Usernames with special chars, script tags, or empty input must be rejected."""
        invalid_usernames: List[str] = [
            "<script>alert(1)</script>",
            "user;rm",
            "user name",
            "mike@ops",
            "",
            "   ",
        ]
        for name in invalid_usernames:
            logger.info("Testing malicious username: %r", name)
            with pytest.raises(ValueError):
                sanitize_username(name)
