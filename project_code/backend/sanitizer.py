"""Input sanitization module for SentinelAI.

Provides functions to sanitize filenames, log queries, IP addresses,
and raw log content. Uses strict regex validation and logging to
neutralize injection attacks and malicious payloads before processing.
"""

import re
import ipaddress
import logging
from typing import List

logger = logging.getLogger(__name__)

# Pre-compiled regex patterns for performance
_SAFE_FILENAME_RE = re.compile(r'^[a-zA-Z0-9_\-\.]+$')

_SCRIPT_TAG_RE = re.compile(r'<\s*/?script[^>]*>', re.IGNORECASE)

_SQL_INJECTION_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r'\bDROP\s+TABLE\b', re.IGNORECASE),
    re.compile(r'\bDROP\s+DATABASE\b', re.IGNORECASE),
    re.compile(r'\bDELETE\s+FROM\b', re.IGNORECASE),
    re.compile(r'\bINSERT\s+INTO\b', re.IGNORECASE),
    re.compile(r'\bUNION\s+SELECT\b', re.IGNORECASE),
    re.compile(r'\bSELECT\s+.*\s+FROM\b', re.IGNORECASE),
    re.compile(r'\bUPDATE\s+.*\s+SET\b', re.IGNORECASE),
    re.compile(r'\bEXEC\s*\(', re.IGNORECASE),
    re.compile(r'\bEXECUTE\s*\(', re.IGNORECASE),
    re.compile(r';\s*--', re.IGNORECASE),
    re.compile(r"'\s*OR\s+'?\d*'?\s*=\s*'?\d*'?", re.IGNORECASE),
]

_SHELL_METACHAR_RE = re.compile(r'[;|&$`]')

_HTML_TAG_RE = re.compile(r'<[^>]+>')

_NULL_BYTE_RE = re.compile(r'\x00')

# Control characters except newline (\n = 0x0A) and tab (\t = 0x09)
_CONTROL_CHAR_RE = re.compile(
    r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
)


def sanitize_filename(name: str) -> str:
    """Sanitize a filename using a strict character whitelist.

    Only allows alphanumeric characters, underscores, hyphens, and dots.
    Rejects empty names, names with path separators, and names that
    fail the whitelist check.

    Args:
        name: The raw filename string to sanitize.

    Returns:
        The validated filename if it passes the whitelist check.

    Raises:
        ValueError: If the filename is empty, contains only whitespace,
            or includes characters outside the whitelist.
    """
    if not name or not name.strip():
        logger.warning("Rejected empty or whitespace-only filename")
        raise ValueError("Filename cannot be empty or whitespace-only")

    stripped: str = name.strip()

    # Block path traversal attempts
    if '/' in stripped or '\\' in stripped:
        logger.warning(
            "Rejected filename with path separator: '%s'", stripped
        )
        raise ValueError(
            f"Filename contains path separators: '{stripped}'"
        )

    if not _SAFE_FILENAME_RE.match(stripped):
        logger.warning(
            "Rejected filename with disallowed characters: '%s'", stripped
        )
        raise ValueError(
            f"Filename contains disallowed characters: '{stripped}'"
        )

    # Block hidden files (starting with dot)
    if stripped.startswith('.'):
        logger.warning("Rejected hidden filename: '%s'", stripped)
        raise ValueError(f"Hidden filenames not allowed: '{stripped}'")

    return stripped


def sanitize_log_query(query: str) -> str:
    """Sanitize a log search query by removing injection patterns.

    Strips script tags, SQL injection keywords, and shell metacharacters
    from the input query string. Each sanitization action is logged.

    Args:
        query: The raw query string from user input.

    Returns:
        The sanitized query string with dangerous patterns removed.
    """
    if not query:
        return query

    cleaned: str = query

    # Strip <script> tags
    if _SCRIPT_TAG_RE.search(cleaned):
        logger.warning("Stripped script tags from query: '%s'", query)
        cleaned = _SCRIPT_TAG_RE.sub('', cleaned)

    # Strip SQL injection patterns
    for pattern in _SQL_INJECTION_PATTERNS:
        if pattern.search(cleaned):
            logger.warning(
                "Stripped SQL injection pattern '%s' from query",
                pattern.pattern,
            )
            cleaned = pattern.sub('', cleaned)

    # Strip shell metacharacters
    if _SHELL_METACHAR_RE.search(cleaned):
        logger.warning(
            "Stripped shell metacharacters from query: '%s'", query
        )
        cleaned = _SHELL_METACHAR_RE.sub('', cleaned)

    # Collapse multiple spaces left by removals
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()

    return cleaned


def validate_ip_address(ip: str) -> bool:
    """Validate whether a string is a valid IPv4 or IPv6 address.

    Uses Python's ipaddress module for strict standards-compliant
    validation rather than fragile regex patterns.

    Args:
        ip: The IP address string to validate.

    Returns:
        True if the string is a valid IPv4 or IPv6 address, False otherwise.
    """
    if not ip or not ip.strip():
        return False
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        logger.debug("Invalid IP address: '%s'", ip)
        return False


def sanitize_log_content(content: str) -> str:
    """Sanitize raw log content before processing.

    Removes null bytes, dangerous control characters (preserving
    newlines and tabs), and HTML tags from raw log content.

    Args:
        content: The raw log content string to sanitize.

    Returns:
        The sanitized log content with dangerous elements removed.
    """
    if not content:
        return content

    sanitized: str = content

    # Remove null bytes
    if _NULL_BYTE_RE.search(sanitized):
        logger.warning("Stripped null bytes from log content")
        sanitized = _NULL_BYTE_RE.sub('', sanitized)

    # Remove control characters (except \n and \t)
    if _CONTROL_CHAR_RE.search(sanitized):
        logger.warning("Stripped control characters from log content")
        sanitized = _CONTROL_CHAR_RE.sub('', sanitized)

    # Remove HTML tags
    if _HTML_TAG_RE.search(sanitized):
        logger.warning("Stripped HTML tags from log content")
        sanitized = _HTML_TAG_RE.sub('', sanitized)

    return sanitized


_SAFE_USERNAME_RE = re.compile(r'^[a-zA-Z0-9_\-]+$')


def sanitize_username(username: str) -> str:
    """Sanitize a username using a strict character whitelist.

    Only allows alphanumeric characters, underscores, and hyphens.
    Rejects empty or whitespace-only names.

    Args:
        username: The raw username string to sanitize.

    Returns:
        The validated, stripped username if it passes the whitelist check.

    Raises:
        ValueError: If the username is empty, whitespace-only,
            or contains disallowed characters.
    """
    if not username or not username.strip():
        logger.warning("Rejected empty or whitespace-only username")
        raise ValueError("Username cannot be empty or whitespace-only")

    stripped: str = username.strip()

    if not _SAFE_USERNAME_RE.match(stripped):
        logger.warning(
            "Rejected username with disallowed characters: '%s'", stripped
        )
        raise ValueError(
            f"Username contains disallowed characters: '{stripped}'"
        )

    return stripped
