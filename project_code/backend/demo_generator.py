"""Demo log data generator for SentinelAI testing and demonstrations.

Generates realistic, chronologically sorted log entries with configurable
user profiles, consistent IP ranges, and a controlled distribution of
normal operations, AI usage, unauthorized access attempts, and suspicious
activity patterns.
"""

import random
import json
import csv
import io
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any, Tuple

logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------
# User profiles: (role, ip_prefix, ip_range_end)
# -----------------------------------------------------------------------
_USER_PROFILES: Dict[str, Dict[str, Any]] = {
    'PARAG': {
        'role': 'admin',
        'ip_prefix': '10.0.0.',
        'ip_range': (1, 10),
    },
    'ALIZA': {
        'role': 'admin',
        'ip_prefix': '10.0.1.',
        'ip_range': (1, 10),
    },
    'john_dev': {
        'role': 'user',
        'ip_prefix': '192.168.1.',
        'ip_range': (1, 20),
    },
    'sarah_analyst': {
        'role': 'user',
        'ip_prefix': '192.168.2.',
        'ip_range': (1, 15),
    },
    'mike_ops': {
        'role': 'user',
        'ip_prefix': '172.16.0.',
        'ip_range': (1, 10),
    },
    'priya_intern': {
        'role': 'viewer',
        'ip_prefix': '192.168.3.',
        'ip_range': (1, 5),
    },
    'alex_viewer': {
        'role': 'viewer',
        'ip_prefix': '192.168.4.',
        'ip_range': (1, 3),
    },
    'chen_ml': {
        'role': 'user',
        'ip_prefix': '10.1.0.',
        'ip_range': (1, 20),
    },
    'fatima_qa': {
        'role': 'user',
        'ip_prefix': '192.168.5.',
        'ip_range': (1, 8),
    },
    'raj_support': {
        'role': 'user',
        'ip_prefix': '192.168.6.',
        'ip_range': (1, 5),
    },
}

# Resource pools
_RESTRICTED_RESOURCES: List[str] = [
    'server-prod-01', 'server-prod-02', 'database-core',
    'vault-secrets', 'admin-panel',
]

_NORMAL_RESOURCES: List[str] = [
    'dashboard', 'docs', 'staging-env', 'test-db', 'monitoring',
    'api-gateway', 'log-archive', 'user-portal',
]

# Action types
_NORMAL_ACTIONS: List[str] = ['access', 'query', 'login', 'download', 'upload', 'modify']
_AI_ACTIONS: List[str] = ['api_call', 'query']
_SUSPICIOUS_ACTIONS: List[str] = ['login', 'access', 'download', 'delete']

# AI model names
_AI_MODELS: List[str] = [
    'gpt-4', 'gpt-4-turbo', 'claude-3-opus',
    'claude-3-sonnet', 'gemini-pro', 'gemini-ultra',
]

# Status outcomes
_SUCCESS_STATUSES: List[str] = ['success', 'success', 'success', 'success']
_DENIED_STATUSES: List[str] = ['denied']
_ERROR_STATUSES: List[str] = ['error']


def _generate_user_ip(user: str) -> str:
    """Generate a consistent IP address for a user from their assigned range.

    Each user has a fixed IP prefix and a range of valid last-octet values.
    A random value within that range is selected.

    Args:
        user: The username to generate an IP for.

    Returns:
        An IPv4 address string within the user's assigned range.
    """
    profile: Dict[str, Any] = _USER_PROFILES.get(user, {
        'ip_prefix': '192.168.99.',
        'ip_range': (1, 5),
    })
    prefix: str = profile['ip_prefix']
    ip_min, ip_max = profile['ip_range']
    return f"{prefix}{random.randint(ip_min, ip_max)}"


def _generate_timestamp(
    base_time: datetime,
    hours_ago_max: int = 24,
) -> str:
    """Generate a random timestamp within the last N hours in ISO format.

    Args:
        base_time: The reference "now" time to calculate offsets from.
        hours_ago_max: Maximum number of hours in the past. Defaults to 24.

    Returns:
        An ISO 8601 formatted timestamp string.
    """
    seconds_offset: int = random.randint(0, hours_ago_max * 3600)
    ts: datetime = base_time - timedelta(seconds=seconds_offset)
    return ts.strftime('%Y-%m-%dT%H:%M:%S')


def _generate_normal_entry(
    user: str,
    base_time: datetime,
) -> Dict[str, Any]:
    """Generate a normal operation log entry.

    Args:
        user: The username performing the action.
        base_time: Reference time for timestamp generation.

    Returns:
        A normalized log entry dictionary for a normal operation.
    """
    profile: Dict[str, Any] = _USER_PROFILES[user]
    return {
        'timestamp': _generate_timestamp(base_time),
        'user': user,
        'role': profile['role'],
        'ip': _generate_user_ip(user),
        'action': random.choice(_NORMAL_ACTIONS),
        'resource': random.choice(_NORMAL_RESOURCES),
        'tokens': 0,
        'status': 'success',
        'details': '',
    }


def _generate_ai_entry(
    user: str,
    base_time: datetime,
    token_range: Tuple[int, int] = (100, 3000),
) -> Dict[str, Any]:
    """Generate an AI model usage log entry with token consumption.

    Args:
        user: The username performing the AI call.
        base_time: Reference time for timestamp generation.
        token_range: Min/max range for random token counts.

    Returns:
        A normalized log entry dictionary for an AI operation.
    """
    profile: Dict[str, Any] = _USER_PROFILES[user]
    model: str = random.choice(_AI_MODELS)
    tokens: int = random.randint(token_range[0], token_range[1])
    return {
        'timestamp': _generate_timestamp(base_time),
        'user': user,
        'role': profile['role'],
        'ip': _generate_user_ip(user),
        'action': random.choice(_AI_ACTIONS),
        'resource': 'api-gateway',
        'tokens': tokens,
        'status': 'success',
        'details': f'model={model}',
    }


def _generate_unauthorized_entry(
    user: str,
    base_time: datetime,
) -> Dict[str, Any]:
    """Generate an unauthorized access attempt to a restricted resource.

    Args:
        user: The non-admin username attempting restricted access.
        base_time: Reference time for timestamp generation.

    Returns:
        A normalized log entry dictionary for an unauthorized access.
    """
    profile: Dict[str, Any] = _USER_PROFILES[user]
    resource: str = random.choice(_RESTRICTED_RESOURCES)
    action: str = random.choice(['access', 'query', 'download', 'modify'])
    status: str = random.choice(['success', 'denied', 'denied'])
    return {
        'timestamp': _generate_timestamp(base_time),
        'user': user,
        'role': profile['role'],
        'ip': _generate_user_ip(user),
        'action': action,
        'resource': resource,
        'tokens': 0,
        'status': status,
        'details': f'Attempted {action} on restricted resource {resource}',
    }


def _generate_suspicious_entry(
    user: str,
    base_time: datetime,
) -> Dict[str, Any]:
    """Generate a suspicious activity log entry.

    Creates entries representing failed logins, rapid access bursts,
    or unusual off-hours activity.

    Args:
        user: The username involved in suspicious activity.
        base_time: Reference time for timestamp generation.

    Returns:
        A normalized log entry dictionary for suspicious activity.
    """
    profile: Dict[str, Any] = _USER_PROFILES[user]
    pattern_type: int = random.randint(1, 3)

    if pattern_type == 1:
        # Failed login
        return {
            'timestamp': _generate_timestamp(base_time),
            'user': user,
            'role': profile['role'],
            'ip': _generate_user_ip(user),
            'action': 'login',
            'resource': 'auth-service',
            'tokens': 0,
            'status': 'error',
            'details': 'Authentication failed: invalid credentials',
        }
    elif pattern_type == 2:
        # Rapid access burst
        return {
            'timestamp': _generate_timestamp(base_time, hours_ago_max=1),
            'user': user,
            'role': profile['role'],
            'ip': _generate_user_ip(user),
            'action': random.choice(_SUSPICIOUS_ACTIONS),
            'resource': random.choice(_NORMAL_RESOURCES + _RESTRICTED_RESOURCES),
            'tokens': 0,
            'status': random.choice(['success', 'denied']),
            'details': 'Rapid sequential access detected',
        }
    else:
        # Off-hours activity
        off_hours_time: datetime = base_time.replace(
            hour=random.randint(1, 4),
            minute=random.randint(0, 59),
        )
        return {
            'timestamp': off_hours_time.strftime('%Y-%m-%dT%H:%M:%S'),
            'user': user,
            'role': profile['role'],
            'ip': _generate_user_ip(user),
            'action': random.choice(['access', 'download', 'delete']),
            'resource': random.choice(_RESTRICTED_RESOURCES),
            'tokens': 0,
            'status': random.choice(['success', 'denied']),
            'details': 'Activity during off-hours window',
        }


def generate_demo_logs(num_entries: int = 500) -> List[Dict[str, Any]]:
    """Generate realistic demo log entries for testing and demonstration.

    Creates a mix of log entries across all user profiles:
        - ~70% normal operations
        - ~15% AI model usage (chen_ml heaviest, sarah_analyst moderate)
        - ~10% restricted resource access by non-admins
        - ~5% suspicious patterns

    Chen_ml exceeds the 50,000 token threshold significantly.
    Sarah_analyst approaches ~80% of the threshold.
    Priya_intern and mike_ops generate most unauthorized access alerts.

    Args:
        num_entries: Total number of log entries to generate. Defaults to 500.

    Returns:
        A list of normalized log entry dictionaries sorted chronologically
        by timestamp.
    """
    base_time: datetime = datetime.now(timezone.utc).replace(tzinfo=None)
    entries: List[Dict[str, Any]] = []

    normal_count: int = int(num_entries * 0.70)
    ai_count: int = int(num_entries * 0.15)
    unauth_count: int = int(num_entries * 0.10)
    suspicious_count: int = num_entries - normal_count - ai_count - unauth_count

    all_users: List[str] = list(_USER_PROFILES.keys())
    non_admin_users: List[str] = [
        u for u in all_users if _USER_PROFILES[u]['role'] != 'admin'
    ]

    # --- Normal operations (70%) ---
    for _ in range(normal_count):
        user: str = random.choice(all_users)
        entries.append(_generate_normal_entry(user, base_time))

    # --- AI model usage (15%) ---
    # chen_ml gets ~50% of AI entries with high tokens
    # sarah_analyst gets ~25% with moderate tokens
    # rest get remaining ~25%
    chen_ai_count: int = int(ai_count * 0.50)
    sarah_ai_count: int = int(ai_count * 0.25)
    others_ai_count: int = ai_count - chen_ai_count - sarah_ai_count

    for _ in range(chen_ai_count):
        entries.append(
            _generate_ai_entry('chen_ml', base_time, token_range=(1500, 5000))
        )
    for _ in range(sarah_ai_count):
        entries.append(
            _generate_ai_entry('sarah_analyst', base_time, token_range=(500, 2500))
        )
    for _ in range(others_ai_count):
        user = random.choice([
            u for u in all_users if u not in ('chen_ml', 'sarah_analyst')
        ])
        entries.append(
            _generate_ai_entry(user, base_time, token_range=(100, 1000))
        )

    # --- Unauthorized access (10%) ---
    # priya_intern ~55%, mike_ops ~35%, others ~10%
    priya_count: int = int(unauth_count * 0.55)
    mike_count: int = int(unauth_count * 0.35)
    others_unauth_count: int = unauth_count - priya_count - mike_count

    for _ in range(priya_count):
        entries.append(
            _generate_unauthorized_entry('priya_intern', base_time)
        )
    for _ in range(mike_count):
        entries.append(
            _generate_unauthorized_entry('mike_ops', base_time)
        )
    for _ in range(others_unauth_count):
        user = random.choice([
            u for u in non_admin_users
            if u not in ('priya_intern', 'mike_ops')
        ])
        entries.append(
            _generate_unauthorized_entry(user, base_time)
        )

    # --- Suspicious patterns (5%) ---
    for _ in range(suspicious_count):
        user = random.choice(non_admin_users)
        entries.append(_generate_suspicious_entry(user, base_time))

    # Sort chronologically
    entries.sort(key=lambda e: e.get('timestamp', ''))

    logger.info(
        "Generated %d demo log entries (normal=%d, ai=%d, unauth=%d, suspicious=%d)",
        len(entries), normal_count, ai_count, unauth_count, suspicious_count,
    )
    return entries


def generate_demo_logs_file(
    file_path: str,
    format: str = 'jsonl',
) -> str:
    """Generate demo logs and write them to a file in the specified format.

    Supports JSONL, CSV, and plain text output formats.

    Args:
        file_path: The output file path to write logs to.
        format: The output format — 'jsonl', 'csv', or 'text'.
            Defaults to 'jsonl'.

    Returns:
        The file path that was written to.

    Raises:
        ValueError: If the format is not 'jsonl', 'csv', or 'text'.
        OSError: If the file cannot be written.
    """
    valid_formats = {'jsonl', 'csv', 'text'}
    if format not in valid_formats:
        raise ValueError(
            f"Invalid format '{format}'; must be one of {valid_formats}"
        )

    entries: List[Dict[str, Any]] = generate_demo_logs()

    try:
        with open(file_path, 'w', encoding='utf-8', newline='') as fh:
            if format == 'jsonl':
                for entry in entries:
                    fh.write(json.dumps(entry) + '\n')

            elif format == 'csv':
                headers: List[str] = [
                    'timestamp', 'user', 'role', 'ip', 'action',
                    'resource', 'tokens', 'status', 'details',
                ]
                writer = csv.DictWriter(fh, fieldnames=headers)
                writer.writeheader()
                for entry in entries:
                    writer.writerow(entry)

            elif format == 'text':
                for entry in entries:
                    level: str = 'INFO'
                    if entry.get('status') == 'error':
                        level = 'ERROR'
                    elif entry.get('status') == 'denied':
                        level = 'WARNING'

                    line: str = (
                        f"{entry.get('timestamp', '')} [{level}] "
                        f"user={entry.get('user', '')} "
                        f"ip={entry.get('ip', '')} "
                        f"action={entry.get('action', '')} "
                        f"resource={entry.get('resource', '')} "
                        f"tokens={entry.get('tokens', 0)} "
                        f"status={entry.get('status', '')} "
                        f"role={entry.get('role', '')} "
                        f"details={entry.get('details', '')}"
                    )
                    fh.write(line + '\n')

    except OSError as exc:
        logger.error("Failed to write demo logs to '%s': %s", file_path, exc)
        raise

    logger.info(
        "Wrote %d demo log entries to '%s' in '%s' format",
        len(entries), file_path, format,
    )
    return file_path
