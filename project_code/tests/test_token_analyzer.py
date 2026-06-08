"""
Tests for backend.analyzers.token_analyzer module.

This module validates token-usage aggregation, threshold alerting,
top-consumer ranking, and hourly-timeline generation for SentinelAI.
"""

import sys
import os
import logging
from typing import Dict, List, Any

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest

from backend.analyzers.token_analyzer import (
    aggregate_token_usage,
    check_thresholds,
    get_top_consumers,
    get_usage_timeline,
)

logger: logging.Logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────

DEFAULT_THRESHOLD: int = 50000


# ── Helper ────────────────────────────────────────────────────────────────


def _make_entry(
    username: str,
    tokens: int,
    timestamp: str = "2024-01-15T10:30:00Z",
    ip: str = "192.168.1.100",
) -> Dict[str, Any]:
    """Build a single token-usage log entry.

    Args:
        username: The user who consumed tokens.
        tokens: Number of tokens consumed.
        timestamp: ISO-8601 timestamp string.
        ip: Source IP address.

    Returns:
        A dictionary representing one log entry.
    """
    return {
        "user": username,
        "tokens": tokens,
        "timestamp": timestamp,
        "ip": ip,
    }


# ── Aggregation ───────────────────────────────────────────────────────────


class TestAggregateTokenUsage:
    """Tests for the aggregate_token_usage function."""

    def test_aggregate_basic(self) -> None:
        """Three entries for the same user must sum correctly.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the aggregated total is incorrect.
        """
        entries: List[Dict[str, Any]] = [
            _make_entry("alice", 10000),
            _make_entry("alice", 15000),
            _make_entry("alice", 5000),
        ]
        usage: Dict[str, Any] = aggregate_token_usage(entries)
        logger.info("Aggregated usage: %s", usage)
        assert usage["alice"]["total_tokens"] == 30000, (
            "Expected 30000 total tokens for alice"
        )

    def test_aggregate_multiple_users(self) -> None:
        """Entries for different users must be aggregated separately.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If per-user aggregation is incorrect.
        """
        entries: List[Dict[str, Any]] = [
            _make_entry("alice", 10000),
            _make_entry("bob", 20000),
            _make_entry("alice", 5000),
            _make_entry("bob", 3000),
        ]
        usage: Dict[str, Any] = aggregate_token_usage(entries)
        logger.info("Multi-user aggregation: %s", usage)
        assert usage["alice"]["total_tokens"] == 15000
        assert usage["bob"]["total_tokens"] == 23000


# ── Threshold Checking ────────────────────────────────────────────────────


class TestCheckThresholds:
    """Tests for the check_thresholds function."""

    def test_threshold_warning_at_80_percent(self) -> None:
        """40 000 / 50 000 = 80 % must trigger a WARNING alert.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the alert level is not WARNING.
        """
        usage: Dict[str, Any] = {
            "heavy_user": {"total_tokens": 40000},
        }
        alerts: List[Dict[str, Any]] = check_thresholds(usage, DEFAULT_THRESHOLD)
        logger.info("80%% threshold alerts: %s", alerts)
        matching: List[Dict[str, Any]] = [
            a for a in alerts if a["user"] == "heavy_user"
        ]
        assert len(matching) == 1, "Expected one alert for heavy_user"
        assert matching[0]["severity"].upper() == "WARNING"

    def test_threshold_critical_at_100_percent(self) -> None:
        """50 000 / 50 000 = 100 % must trigger a CRITICAL alert.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the alert level is not CRITICAL.
        """
        usage: Dict[str, Any] = {
            "max_user": {"total_tokens": 50000},
        }
        alerts: List[Dict[str, Any]] = check_thresholds(usage, DEFAULT_THRESHOLD)
        logger.info("100%% threshold alerts: %s", alerts)
        matching: List[Dict[str, Any]] = [
            a for a in alerts if a["user"] == "max_user"
        ]
        assert len(matching) == 1
        assert matching[0]["severity"].upper() == "CRITICAL"

    def test_threshold_exceeded(self) -> None:
        """75 000 / 50 000 = 150 % must trigger CRITICAL with correct percentage.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the alert level or percentage is wrong.
        """
        usage: Dict[str, Any] = {
            "over_user": {"total_tokens": 75000},
        }
        alerts: List[Dict[str, Any]] = check_thresholds(usage, DEFAULT_THRESHOLD)
        logger.info("150%% threshold alerts: %s", alerts)
        matching: List[Dict[str, Any]] = [
            a for a in alerts if a["user"] == "over_user"
        ]
        assert len(matching) == 1
        assert matching[0]["severity"].upper() == "CRITICAL"
        assert matching[0]["percentage"] == 150.0, "Expected 150.0% usage"

    def test_below_threshold_no_alert(self) -> None:
        """20 000 / 50 000 = 40 % must NOT trigger any alert.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If an alert is raised for low usage.
        """
        usage: Dict[str, Any] = {
            "light_user": {"total_tokens": 20000},
        }
        alerts: List[Dict[str, Any]] = check_thresholds(usage, DEFAULT_THRESHOLD)
        logger.info("40%% threshold alerts: %s", alerts)
        matching: List[Dict[str, Any]] = [
            a for a in alerts if a["user"] == "light_user"
        ]
        assert len(matching) == 0, "No alert expected for 40% usage"


# ── Top Consumers ─────────────────────────────────────────────────────────


class TestTopConsumers:
    """Tests for the get_top_consumers function."""

    def test_top_consumers_ranking(self) -> None:
        """Consumers must be returned in descending token-count order.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If the ranking order is incorrect.
        """
        usage: Dict[str, Any] = {
            "alice": {"total_tokens": 10000, "ips": {"10.0.0.1"}},
            "bob": {"total_tokens": 50000, "ips": {"10.0.0.2"}},
            "carol": {"total_tokens": 30000, "ips": {"10.0.0.3"}},
        }
        top: List[Dict[str, Any]] = get_top_consumers(usage, n=3)
        logger.info("Top consumers: %s", top)
        assert top[0]["user"] == "bob"
        assert top[1]["user"] == "carol"
        assert top[2]["user"] == "alice"

    def test_top_consumers_with_ips(self) -> None:
        """Each consumer entry must include collected IP addresses.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If IPs are missing from the result.
        """
        usage: Dict[str, Any] = {
            "alice": {
                "total_tokens": 25000,
                "ips": {"10.0.0.1", "10.0.0.5"},
            },
        }
        top: List[Dict[str, Any]] = get_top_consumers(usage, n=1)
        logger.info("Top consumer with IPs: %s", top)
        assert len(top) == 1
        # IPs may be a list or set — just ensure they are present
        consumer_ips = top[0].get("ips", [])
        assert len(consumer_ips) >= 2, "Expected at least 2 IPs for alice"


# ── Usage Timeline ────────────────────────────────────────────────────────


class TestUsageTimeline:
    """Tests for the get_usage_timeline function."""

    def test_usage_timeline(self) -> None:
        """Entries at different hours must map into the correct hourly buckets.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If hourly aggregation is incorrect.
        """
        entries: List[Dict[str, Any]] = [
            _make_entry("alice", 1000, timestamp="2024-01-15T10:00:00Z"),
            _make_entry("alice", 2000, timestamp="2024-01-15T10:30:00Z"),
            _make_entry("bob", 3000, timestamp="2024-01-15T11:00:00Z"),
            _make_entry("alice", 500, timestamp="2024-01-15T11:45:00Z"),
        ]
        timeline: List[Dict[str, Any]] = get_usage_timeline(entries)
        logger.info("Usage timeline: %s", timeline)

        # Hour 10 should have 1000 + 2000 = 3000
        hour_10_key: str = "2024-01-15T10"
        hour_10_total: int = sum(
            item["total_tokens"] for item in timeline if hour_10_key in item["hour"]
        )
        assert hour_10_total == 3000, f"Expected 3000 tokens in hour 10, got {hour_10_total}"

        # Hour 11 should have 3000 + 500 = 3500
        hour_11_key: str = "2024-01-15T11"
        hour_11_total: int = sum(
            item["total_tokens"] for item in timeline if hour_11_key in item["hour"]
        )
        assert hour_11_total == 3500, f"Expected 3500 tokens in hour 11, got {hour_11_total}"

    def test_empty_logs(self) -> None:
        """Empty log list must return empty results everywhere.

        Args:
            None.

        Returns:
            None.

        Raises:
            AssertionError: If empty input produces non-empty output.
        """
        usage: Dict[str, Any] = aggregate_token_usage([])
        logger.info("Empty aggregation: %s", usage)
        assert usage == {} or len(usage) == 0

        timeline: List[Dict[str, Any]] = get_usage_timeline([])
        logger.info("Empty timeline: %s", timeline)
        assert timeline == [] or len(timeline) == 0
