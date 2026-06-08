"""Access analyzer module for SentinelAI.

Detects unauthorized access to restricted resources by non-admin users.
Classifies alerts by severity level and generates access summaries.
"""

import logging
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

# Severity classification for restricted resources
_CRITICAL_RESOURCES = {'vault-secrets', 'admin-panel'}
_HIGH_RESOURCES = {'server-prod-01', 'server-prod-02', 'database-core'}


def _classify_severity(resource: str) -> str:
    """Classify the severity of an unauthorized access based on the resource.

    Args:
        resource: The resource name that was accessed.

    Returns:
        A severity string: 'CRITICAL', 'HIGH', or 'MEDIUM'.
    """
    resource_lower: str = resource.lower().strip()
    if resource_lower in _CRITICAL_RESOURCES:
        return 'CRITICAL'
    if resource_lower in _HIGH_RESOURCES:
        return 'HIGH'
    return 'MEDIUM'


def detect_unauthorized_access(
    log_entries: List[Dict[str, Any]],
    config: Any,
) -> List[Dict[str, Any]]:
    """Detect unauthorized access attempts to restricted resources.

    Flags log entries where a non-admin user accesses a resource listed
    in the configuration's restricted resources set. Each flagged entry
    is annotated with a severity classification.

    Severity levels:
        - CRITICAL: vault-secrets, admin-panel
        - HIGH: server-prod-01, server-prod-02, database-core
        - MEDIUM: other restricted resources

    Args:
        log_entries: List of normalized log entry dictionaries.
        config: A Config instance with ``is_admin()`` method and
            ``RESTRICTED_RESOURCES`` attribute.

    Returns:
        A list of alert dictionaries, each containing:
            - timestamp (str): When the access occurred.
            - user (str): The username that attempted access.
            - ip (str): The source IP address.
            - resource (str): The restricted resource accessed.
            - action (str): The action performed.
            - severity (str): CRITICAL, HIGH, or MEDIUM.
            - description (str): Human-readable alert description.
    """
    alerts: List[Dict[str, Any]] = []

    for entry in log_entries:
        user: str = entry.get('user', 'unknown')
        resource: str = entry.get('resource', '')

        # Skip if user is an admin — admins are authorized
        if config.is_admin(user):
            continue

        # Skip if resource is not restricted
        if resource.lower().strip() not in config.RESTRICTED_RESOURCES:
            continue

        severity: str = _classify_severity(resource)
        alert: Dict[str, Any] = {
            'timestamp': entry.get('timestamp', ''),
            'user': user,
            'ip': entry.get('ip', ''),
            'resource': resource,
            'action': entry.get('action', 'unknown'),
            'severity': severity,
            'description': (
                f"Non-admin user '{user}' accessed restricted resource "
                f"'{resource}' ({severity} severity) from IP "
                f"{entry.get('ip', 'unknown')}"
            ),
        }
        alerts.append(alert)

    logger.info(
        "Detected %d unauthorized access alerts from %d log entries",
        len(alerts), len(log_entries),
    )
    return alerts


def get_access_summary(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Generate a summary of unauthorized access alerts.

    Aggregates alert counts by severity, user, and resource, and
    identifies the most targeted resource and most flagged user.

    Args:
        alerts: List of alert dictionaries from ``detect_unauthorized_access``.

    Returns:
        A summary dictionary containing:
            - total_alerts (int): Total number of alerts.
            - by_severity (Dict[str, int]): Alert count per severity level.
            - by_user (Dict[str, int]): Alert count per username.
            - by_resource (Dict[str, int]): Alert count per resource.
            - most_targeted_resource (str): Resource with most alerts.
            - most_flagged_user (str): User with most alerts.
    """
    by_severity: Dict[str, int] = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0}
    by_user: Dict[str, int] = {}
    by_resource: Dict[str, int] = {}

    for alert in alerts:
        severity: str = alert.get('severity', 'MEDIUM')
        user: str = alert.get('user', 'unknown')
        resource: str = alert.get('resource', 'unknown')

        by_severity[severity] = by_severity.get(severity, 0) + 1
        by_user[user] = by_user.get(user, 0) + 1
        by_resource[resource] = by_resource.get(resource, 0) + 1

    most_targeted_resource: str = ''
    most_flagged_user: str = ''

    if by_resource:
        most_targeted_resource = max(by_resource, key=by_resource.get)  # type: ignore[arg-type]
    if by_user:
        most_flagged_user = max(by_user, key=by_user.get)  # type: ignore[arg-type]

    summary: Dict[str, Any] = {
        'total_alerts': len(alerts),
        'by_severity': by_severity,
        'by_user': by_user,
        'by_resource': by_resource,
        'most_targeted_resource': most_targeted_resource,
        'most_flagged_user': most_flagged_user,
    }

    logger.info(
        "Access summary: %d total alerts, most flagged user='%s', "
        "most targeted resource='%s'",
        len(alerts), most_flagged_user, most_targeted_resource,
    )
    return summary
