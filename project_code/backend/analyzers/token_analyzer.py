"""Token usage analyzer module for SentinelAI.

Provides per-user token aggregation, threshold alerting, top consumer
ranking, hourly usage timelines, and AI model breakdown analytics.
"""

import re
import logging
from typing import Dict, List, Any, Optional, Set

logger = logging.getLogger(__name__)

# Regex to extract model name from details field
_MODEL_RE = re.compile(r'model[=:]\s*(\S+)', re.IGNORECASE)


def aggregate_token_usage(
    log_entries: List[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Aggregate token usage statistics per user.

    Processes all log entries and accumulates per-user metrics including
    total tokens consumed, request count, unique IP addresses, and an
    hourly breakdown of token usage.

    Args:
        log_entries: List of normalized log entry dictionaries.

    Returns:
        A dictionary keyed by username, each value containing:
            - total_tokens (int): Sum of all tokens used.
            - request_count (int): Number of requests with tokens > 0.
            - ips (List[str]): List of unique source IP addresses.
            - hourly_breakdown (Dict[str, int]): Tokens per hour (HH:00 keys).
    """
    usage: Dict[str, Dict[str, Any]] = {}

    for entry in log_entries:
        user: str = entry.get('user', 'unknown')
        tokens: int = 0
        try:
            tokens = int(entry.get('tokens', 0))
        except (ValueError, TypeError):
            tokens = 0

        if tokens <= 0:
            continue

        if user not in usage:
            usage[user] = {
                'total_tokens': 0,
                'request_count': 0,
                'ips': set(),
                'hourly_breakdown': {},
            }

        usage[user]['total_tokens'] += tokens
        usage[user]['request_count'] += 1

        ip: str = entry.get('ip', '')
        if ip:
            usage[user]['ips'].add(ip)

        # Extract hour from timestamp
        timestamp: str = entry.get('timestamp', '')
        hour_key: str = _extract_hour(timestamp)
        if hour_key:
            breakdown: Dict[str, int] = usage[user]['hourly_breakdown']
            breakdown[hour_key] = breakdown.get(hour_key, 0) + tokens

    # Convert IP sets to sorted lists for JSON serialization
    for user_data in usage.values():
        user_data['ips'] = sorted(user_data['ips'])

    logger.info(
        "Aggregated token usage for %d users from log entries", len(usage)
    )
    return usage


def check_thresholds(
    usage: Dict[str, Dict[str, Any]],
    threshold: int,
) -> List[Dict[str, Any]]:
    """Check per-user token usage against a configurable threshold.

    Generates alerts for users who have consumed >=80% (WARNING)
    or >=100% (CRITICAL) of the daily token threshold.

    Args:
        usage: Per-user token usage dictionary from ``aggregate_token_usage``.
        threshold: The maximum allowed tokens per user per day.

    Returns:
        A list of alert dictionaries, each containing:
            - user (str): The username.
            - total_tokens (int): Total tokens consumed.
            - threshold (int): The configured threshold.
            - percentage (float): Usage as a percentage of threshold.
            - ips (List[str]): IP addresses used by this user.
            - severity (str): 'CRITICAL' (>=100%) or 'WARNING' (>=80%).
    """
    alerts: List[Dict[str, Any]] = []

    if threshold <= 0:
        logger.warning("Token threshold is %d; skipping threshold checks", threshold)
        return alerts

    for user, data in usage.items():
        total: int = data.get('total_tokens', 0)
        percentage: float = (total / threshold) * 100.0

        if percentage >= 100.0:
            severity = 'CRITICAL'
        elif percentage >= 80.0:
            severity = 'WARNING'
        else:
            continue

        alert: Dict[str, Any] = {
            'user': user,
            'total_tokens': total,
            'threshold': threshold,
            'percentage': round(percentage, 2),
            'ips': data.get('ips', []),
            'severity': severity,
        }
        alerts.append(alert)
        logger.info(
            "Threshold alert: user='%s' at %.1f%% (%s)",
            user, percentage, severity,
        )

    # Sort by severity (CRITICAL first) then by percentage descending
    severity_order: Dict[str, int] = {'CRITICAL': 0, 'WARNING': 1}
    alerts.sort(
        key=lambda a: (severity_order.get(a['severity'], 2), -a['percentage'])
    )

    return alerts


def get_top_consumers(
    usage: Dict[str, Dict[str, Any]],
    n: int = 10,
) -> List[Dict[str, Any]]:
    """Return the top N token consumers ranked by total usage.

    Args:
        usage: Per-user token usage dictionary from ``aggregate_token_usage``.
        n: Number of top consumers to return. Defaults to 10.

    Returns:
        A list of dictionaries sorted by total_tokens descending, each containing:
            - user (str): The username.
            - total_tokens (int): Total tokens consumed.
            - request_count (int): Number of token-consuming requests.
            - ips (List[str]): IP addresses used by this user.
    """
    consumers: List[Dict[str, Any]] = [
        {
            'user': user,
            'total_tokens': data.get('total_tokens', 0),
            'request_count': data.get('request_count', 0),
            'ips': data.get('ips', []),
        }
        for user, data in usage.items()
    ]

    consumers.sort(key=lambda c: c['total_tokens'], reverse=True)

    top: List[Dict[str, Any]] = consumers[:n]
    logger.info("Top %d consumers identified out of %d users", len(top), len(usage))
    return top


def get_usage_timeline(
    log_entries: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Build an hourly timeline of token usage and request counts.

    Groups token usage into one-hour buckets and returns them sorted
    chronologically.

    Args:
        log_entries: List of normalized log entry dictionaries.

    Returns:
        A list of hourly bucket dictionaries sorted by hour, each containing:
            - hour (str): The hour label in 'YYYY-MM-DDTHH:00' format.
            - total_tokens (int): Sum of tokens in this hour.
            - request_count (int): Number of requests in this hour.
    """
    buckets: Dict[str, Dict[str, int]] = {}

    for entry in log_entries:
        tokens: int = 0
        try:
            tokens = int(entry.get('tokens', 0))
        except (ValueError, TypeError):
            tokens = 0

        timestamp: str = entry.get('timestamp', '')
        hour_key: str = _extract_hour(timestamp)
        if not hour_key:
            continue

        if hour_key not in buckets:
            buckets[hour_key] = {'total_tokens': 0, 'request_count': 0}

        if tokens > 0:
            buckets[hour_key]['total_tokens'] += tokens
        buckets[hour_key]['request_count'] += 1

    timeline: List[Dict[str, Any]] = [
        {
            'hour': hour,
            'total_tokens': data['total_tokens'],
            'request_count': data['request_count'],
        }
        for hour, data in sorted(buckets.items())
    ]

    logger.info("Built usage timeline with %d hourly buckets", len(timeline))
    return timeline


def get_model_breakdown(
    log_entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Aggregate token usage grouped by AI model name.

    Extracts model names from the 'details' field of log entries
    (looking for patterns like 'model=gpt-4' or 'model:claude-3')
    and aggregates token counts per model.

    Args:
        log_entries: List of normalized log entry dictionaries.

    Returns:
        A dictionary keyed by model name, each value containing:
            - total_tokens (int): Sum of tokens for this model.
            - request_count (int): Number of requests using this model.
    """
    breakdown: Dict[str, Dict[str, int]] = {}

    for entry in log_entries:
        tokens: int = 0
        try:
            tokens = int(entry.get('tokens', 0))
        except (ValueError, TypeError):
            tokens = 0

        if tokens <= 0:
            continue

        details: str = entry.get('details', '')
        model_name: Optional[str] = _extract_model_name(details)

        if model_name is None:
            model_name = 'unknown'

        if model_name not in breakdown:
            breakdown[model_name] = {'total_tokens': 0, 'request_count': 0}

        breakdown[model_name]['total_tokens'] += tokens
        breakdown[model_name]['request_count'] += 1

    logger.info(
        "Model breakdown: %d distinct models identified", len(breakdown)
    )
    return breakdown


def _extract_hour(timestamp: str) -> str:
    """Extract the hour component from an ISO-format timestamp.

    Args:
        timestamp: An ISO-format timestamp string
            (e.g., '2024-01-15T10:23:45').

    Returns:
        A string in 'YYYY-MM-DDTHH:00' format, or empty string if
        extraction fails.
    """
    if not timestamp or len(timestamp) < 13:
        return ''
    try:
        # Handle both 'T' and space separators
        ts: str = timestamp.replace(' ', 'T')
        # Extract up to the hour: YYYY-MM-DDTHH
        date_hour: str = ts[:13]
        return f"{date_hour}:00"
    except (IndexError, AttributeError):
        return ''


def _extract_model_name(details: str) -> Optional[str]:
    """Extract an AI model name from a details string.

    Looks for patterns like 'model=gpt-4', 'model:claude-3-opus',
    or 'model: gemini-pro'.

    Args:
        details: The details/description field from a log entry.

    Returns:
        The extracted model name string, or None if no model is found.
    """
    if not details:
        return None

    match = _MODEL_RE.search(details)
    if match:
        return match.group(1).strip()

    return None
