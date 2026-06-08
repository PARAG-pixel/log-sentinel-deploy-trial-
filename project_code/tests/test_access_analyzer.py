"""
Tests for backend.analyzers.access_analyzer module.

This module validates unauthorized-access detection logic, admin
recognition (including case-insensitivity), severity classification,
and access-summary generation.
"""

import sys
import os
import logging
from typing import Dict, List, Any, Set
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest

from backend.analyzers.access_analyzer import (
    detect_unauthorized_access,
    get_access_summary,
)

logger: logging.Logger = logging.getLogger(__name__)


# ── Mock Config ───────────────────────────────────────────────────────────


@dataclass
class MockConfig:
    """Lightweight stand-in for backend.config.Config.

    Attributes:
        admins: The set of admin usernames (stored lowercase).
        RESTRICTED_RESOURCES: Resources that require admin access.
        TOKEN_THRESHOLD: Token usage threshold (unused here, kept for
            interface parity).
    """

    admins: Set[str] = field(
        default_factory=lambda: {"parag", "aliza"}
    )
    RESTRICTED_RESOURCES: Set[str] = field(
        default_factory=lambda: {
            "server-prod-01",
            "server-prod-02",
            "database-core",
            "vault-secrets",
            "admin-panel",
        }
    )
    TOKEN_THRESHOLD: int = 50000

    def is_admin(self, username: str) -> bool:
        """Check whether *username* is a recognised admin.

        Args:
            username: The username to check (case-insensitive).

        Returns:
            True if the user is an admin, False otherwise.
        """
        return username.lower() in self.admins

    def add_admin(self, username: str) -> None:
        """Dynamically add a new admin.

        Args:
            username: The username to promote (case-insensitive).

        Returns:
            None.
        """
        self.admins.add(username.lower())

    def remove_admin(self, username: str) -> None:
        """Remove an admin.

        Args:
            username: The username to demote (case-insensitive).

        Returns:
            None.
        """
        self.admins.discard(username.lower())


# ── Helper to build log entries ───────────────────────────────────────────


def _make_entry(
    username: str,
    resource: str,
    timestamp: str = "2024-01-15T10:30:00Z",
    ip: str = "192.168.1.100",
) -> Dict[str, str]:
    """Create a single log entry dict.

    Args:
        username: The user who accessed the resource.
        resource: The resource that was accessed.
        timestamp: ISO-8601 timestamp string.
        ip: Source IP address.

    Returns:
        A dictionary representing one log entry.
    """
    return {
        "user": username,
        "resource": resource,
        "timestamp": timestamp,
        "ip": ip,
    }


# ── Admin Recognition ─────────────────────────────────────────────────────


class TestAdminAccess:
    """Ensure default admins are never flagged for unauthorized access."""

    def test_admin_access_not_flagged(self) -> None:
        """PARAG accessing server-prod-01 must NOT be flagged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If PARAG is incorrectly flagged.
        """
        config: MockConfig = MockConfig()
        entries: List[Dict[str, str]] = [_make_entry("parag", "server-prod-01")]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Alerts for parag/server-prod-01: %s", alerts)
        assert len(alerts) == 0, "Admin PARAG should never be flagged"

    def test_admin_case_insensitive(self) -> None:
        """Admin lookup must be case-insensitive ('parag', 'PARAG', 'Parag').

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If any casing variant of PARAG is flagged.
        """
        config: MockConfig = MockConfig()
        variants: List[str] = ["parag", "PARAG", "Parag"]
        for name in variants:
            entries: List[Dict[str, str]] = [_make_entry(name, "server-prod-01")]
            alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
            logger.info("Alerts for %s/server-prod-01: %s", name, alerts)
            assert len(alerts) == 0, f"Admin '{name}' should not be flagged"

    def test_aliza_admin_not_flagged(self) -> None:
        """ALIZA accessing vault-secrets must NOT be flagged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If ALIZA is incorrectly flagged.
        """
        config: MockConfig = MockConfig()
        entries: List[Dict[str, str]] = [_make_entry("aliza", "vault-secrets")]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Alerts for aliza/vault-secrets: %s", alerts)
        assert len(alerts) == 0, "Admin ALIZA should never be flagged"


# ── Unauthorized Access Detection ─────────────────────────────────────────


class TestUnauthorizedAccess:
    """Verify that non-admin users accessing restricted resources ARE flagged."""

    def test_unauthorized_access_detected(self) -> None:
        """john_dev accessing server-prod-01 IS flagged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If non-admin access goes undetected.
        """
        config: MockConfig = MockConfig()
        entries: List[Dict[str, str]] = [_make_entry("john_dev", "server-prod-01")]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Alerts for john_dev/server-prod-01: %s", alerts)
        assert len(alerts) == 1, "Non-admin should be flagged for restricted access"
        assert alerts[0]["user"] == "john_dev"

    def test_normal_access_not_flagged(self) -> None:
        """Non-admin accessing a non-restricted resource is NOT flagged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If normal access is incorrectly flagged.
        """
        config: MockConfig = MockConfig()
        entries: List[Dict[str, str]] = [_make_entry("john_dev", "public-api")]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Alerts for john_dev/public-api: %s", alerts)
        assert len(alerts) == 0, "Non-restricted resource should not trigger alert"

    def test_empty_logs(self) -> None:
        """An empty log list must return an empty alert list.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If empty input produces non-empty output.
        """
        config: MockConfig = MockConfig()
        alerts: List[Dict[str, Any]] = detect_unauthorized_access([], config)
        logger.info("Alerts for empty logs: %s", alerts)
        assert alerts == [], "Empty logs should produce empty alerts"


# ── Severity Classification ───────────────────────────────────────────────


class TestSeverityClassification:
    """Verify correct severity levels for different restricted resources."""

    def test_severity_critical(self) -> None:
        """Access to vault-secrets and admin-panel must be CRITICAL.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If severity is not CRITICAL.
        """
        config: MockConfig = MockConfig()
        critical_resources: List[str] = ["vault-secrets", "admin-panel"]
        for resource in critical_resources:
            entries: List[Dict[str, str]] = [_make_entry("hacker", resource)]
            alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
            logger.info("Severity for %s: %s", resource, alerts)
            assert len(alerts) == 1
            assert alerts[0]["severity"].upper() == "CRITICAL", (
                f"Expected CRITICAL severity for '{resource}'"
            )

    def test_severity_high(self) -> None:
        """Access to server-prod-* and database-core must be HIGH.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If severity is not HIGH.
        """
        config: MockConfig = MockConfig()
        high_resources: List[str] = [
            "server-prod-01",
            "server-prod-02",
            "database-core",
        ]
        for resource in high_resources:
            entries: List[Dict[str, str]] = [_make_entry("intruder", resource)]
            alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
            logger.info("Severity for %s: %s", resource, alerts)
            assert len(alerts) == 1
            assert alerts[0]["severity"].upper() == "HIGH", (
                f"Expected HIGH severity for '{resource}'"
            )

    def test_severity_medium(self) -> None:
        """Access to other restricted resources must be MEDIUM.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If severity is not MEDIUM.
        """
        config: MockConfig = MockConfig()
        # Add a custom restricted resource that isn't critical or high
        config.RESTRICTED_RESOURCES.add("staging-server")
        entries: List[Dict[str, str]] = [_make_entry("intern", "staging-server")]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Severity for staging-server: %s", alerts)
        assert len(alerts) == 1
        assert alerts[0]["severity"].upper() == "MEDIUM", (
            "Expected MEDIUM severity for non-critical restricted resource"
        )


# ── Dynamic Admin ─────────────────────────────────────────────────────────


class TestDynamicAdmin:
    """Verify that dynamically added admins are respected."""

    def test_dynamic_admin_not_flagged(self) -> None:
        """A newly added admin must not be flagged.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If a dynamic admin is incorrectly flagged.
        """
        config: MockConfig = MockConfig()
        # First, verify new_user IS flagged before promotion
        entries: List[Dict[str, str]] = [_make_entry("new_admin", "server-prod-01")]
        alerts_before: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        assert len(alerts_before) == 1, "Non-admin should be flagged initially"

        # Promote and re-check
        config.add_admin("new_admin")
        alerts_after: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        logger.info("Alerts after promotion: %s", alerts_after)
        assert len(alerts_after) == 0, "Newly promoted admin should not be flagged"


# ── Access Summary ────────────────────────────────────────────────────────


class TestAccessSummary:
    """Verify that get_access_summary produces correct statistics."""

    def test_access_summary(self) -> None:
        """Summary stats must reflect the alert list accurately.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the summary does not match expected values.
        """
        config: MockConfig = MockConfig()
        entries: List[Dict[str, str]] = [
            _make_entry("hacker1", "vault-secrets"),
            _make_entry("hacker2", "server-prod-01"),
            _make_entry("hacker3", "admin-panel"),
            _make_entry("parag", "vault-secrets"),  # admin — not flagged
        ]
        alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
        summary: Dict[str, Any] = get_access_summary(alerts)
        logger.info("Access summary: %s", summary)

        assert summary["total_alerts"] == 3, "Expected 3 alerts (parag is admin)"
        assert summary["by_severity"]["CRITICAL"] >= 2, "Expected at least 2 CRITICAL alerts"
        assert summary["by_severity"]["HIGH"] >= 1, "Expected at least 1 HIGH alert"
