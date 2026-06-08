"""Log parser module supporting multiple log formats with O(1) memory streaming.

Supports JSONL, CSV, and plain text log formats. Detects format automatically
via file extension and content sniffing. Streams files in 4KB buffered chunks
using generators to maintain constant memory usage regardless of file size.
All parsed entries are normalized to a common schema.
"""

import json
import csv
import re
import os
import io
import logging
from typing import Dict, List, Any, Optional, Generator

logger = logging.getLogger(__name__)

# Common schema field defaults
_SCHEMA_DEFAULTS: Dict[str, Any] = {
    'timestamp': '',
    'user': 'unknown',
    'role': 'unknown',
    'ip': '',
    'action': 'unknown',
    'resource': '',
    'tokens': 0,
    'status': 'unknown',
    'details': '',
}

# Chunk size for streaming reads (4KB as required by architecture)
_CHUNK_SIZE: int = 4096

# Regex for parsing text log lines
# Matches: 2024-01-15 10:23:45 [WARNING] key=value key=value ...
_TEXT_LOG_TIMESTAMP_RE = re.compile(
    r'^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)'
)
_TEXT_LOG_LEVEL_RE = re.compile(r'\[(INFO|WARNING|ERROR|DEBUG|CRITICAL)\]', re.IGNORECASE)
_KEY_VALUE_RE = re.compile(r'(\w+)=(\S+)')

# Extension-to-format mapping
_EXTENSION_MAP: Dict[str, str] = {
    '.jsonl': 'jsonl',
    '.json': 'jsonl',
    '.csv': 'csv',
    '.txt': 'text',
    '.log': 'text',
}


def detect_format(file_path: str) -> str:
    """Detect the log file format based on content sniffing and extension.

    First reads the first line and attempts to parse it as JSON,
    then checks for CSV-like structure. If content sniffing is ambiguous,
    falls back to extension-based detection.

    Args:
        file_path: Absolute or relative path to the log file.

    Returns:
        A format string: 'jsonl', 'csv', or 'text'.

    Raises:
        FileNotFoundError: If the file does not exist.
        OSError: If the file cannot be read.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Log file not found: '{file_path}'")

    # Try content sniffing first
    try:
        with open(file_path, 'r', encoding='utf-8') as fh:
            first_line: str = fh.readline().strip()
    except UnicodeDecodeError:
        logger.warning(
            "File '%s' is not valid UTF-8; defaulting to text format",
            file_path,
        )
        return 'text'

    if first_line:
        # Try JSON
        try:
            json.loads(first_line)
            logger.info("Content sniffing detected JSONL for '%s'", file_path)
            return 'jsonl'
        except json.JSONDecodeError:
            pass

        # Try CSV (check if header-like with commas)
        if ',' in first_line and not first_line.startswith('{'):
            parts = first_line.split(',')
            if len(parts) >= 3:
                logger.info("Content sniffing detected CSV for '%s'", file_path)
                return 'csv'

    # Fallback to extension-based detection
    _, ext = os.path.splitext(file_path)
    ext_lower: str = ext.lower()
    if ext_lower in _EXTENSION_MAP:
        detected: str = _EXTENSION_MAP[ext_lower]
        logger.info(
            "Detected format '%s' for file '%s' via extension fallback",
            detected, file_path,
        )
        return detected

    logger.info("Defaulting to text format for '%s'", file_path)
    return 'text'


def stream_log_lines(
    file_path: str,
    format_hint: str = 'auto',
) -> Generator[Dict[str, Any], None, None]:
    """Stream and parse log entries from a file in 4KB buffered chunks.

    Reads the file in 4KB chunks to maintain O(1) memory usage. Accumulates
    partial lines in a buffer and yields fully parsed, normalized log entry
    dictionaries as they become available.

    Args:
        file_path: Path to the log file to stream.
        format_hint: Format override — 'jsonl', 'csv', 'text', or 'auto'
            for automatic detection.

    Yields:
        Normalized log entry dictionaries conforming to the common schema.

    Raises:
        FileNotFoundError: If the file does not exist.
        OSError: If the file cannot be read.
        ValueError: If format_hint is not a recognized value.
    """
    valid_formats = {'auto', 'jsonl', 'csv', 'text'}
    if format_hint not in valid_formats:
        raise ValueError(
            f"Invalid format_hint '{format_hint}'; "
            f"must be one of {valid_formats}"
        )

    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Log file not found: '{file_path}'")

    # Detect format
    fmt: str = format_hint if format_hint != 'auto' else detect_format(file_path)
    logger.info("Streaming file '%s' with format '%s'", file_path, fmt)

    csv_headers: Optional[List[str]] = None
    line_count: int = 0
    parse_error_count: int = 0

    try:
        with open(file_path, 'r', encoding='utf-8') as fh:
            buffer: str = ''

            while True:
                chunk: str = fh.read(_CHUNK_SIZE)
                if not chunk and not buffer:
                    break

                buffer += chunk
                lines: List[str] = buffer.split('\n')

                # If the chunk didn't end with a newline, the last element
                # is an incomplete line — keep it in the buffer
                if chunk and not chunk.endswith('\n'):
                    buffer = lines[-1]
                    lines = lines[:-1]
                else:
                    buffer = ''

                for raw_line in lines:
                    stripped: str = raw_line.strip()
                    if not stripped:
                        continue

                    # For CSV, capture headers from the first line
                    if fmt == 'csv' and csv_headers is None:
                        csv_headers = [
                            h.strip().lower() for h in stripped.split(',')
                        ]
                        logger.debug("CSV headers: %s", csv_headers)
                        continue

                    parsed: Optional[Dict[str, Any]] = None

                    if fmt == 'jsonl':
                        parsed = parse_jsonl_line(stripped)
                    elif fmt == 'csv':
                        parsed = parse_csv_line(stripped, csv_headers or [])
                    elif fmt == 'text':
                        parsed = parse_text_line(stripped)

                    if parsed is not None:
                        line_count += 1
                        yield parsed
                    else:
                        parse_error_count += 1

                # If no more data from file and buffer is empty, we're done
                if not chunk:
                    break

    except UnicodeDecodeError as exc:
        logger.error(
            "Unicode decode error in file '%s': %s", file_path, exc
        )
        raise OSError(
            f"File '{file_path}' contains invalid UTF-8 data"
        ) from exc

    logger.info(
        "Finished streaming '%s': %d entries parsed, %d errors",
        file_path, line_count, parse_error_count,
    )


def parse_jsonl_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single JSON line and normalize to the common schema.

    Args:
        line: A single line of text expected to be valid JSON.

    Returns:
        A normalized log entry dictionary, or None if parsing fails.
    """
    try:
        raw: Dict[str, Any] = json.loads(line)
        if not isinstance(raw, dict):
            logger.warning("JSONL line is not a dict: %s", type(raw).__name__)
            return None
        return _normalize_entry(raw)
    except json.JSONDecodeError as exc:
        logger.warning("Malformed JSONL line (skipped): %s", exc)
        return None


def parse_text_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a plain text log line into the common schema.

    Supports formats like:
        2024-01-15 10:23:45 [WARNING] user=john ip=192.168.1.5 action=access
        2024-01-15T10:23:45 WARNING user=john action=access resource=server-prod-01
        2024-01-15 10:30:00 | john_dev | server-prod-01 | 1500 tokens | 192.168.1.100

    Extracts timestamp, optional log level, and key=value pairs or pipe-separated fields.

    Args:
        line: A single plain text log line.

    Returns:
        A normalized log entry dictionary, or None if the line cannot
        be parsed into meaningful data.
    """
    if not line.strip():
        return None

    raw: Dict[str, Any] = {}

    if '|' in line:
        parts = [p.strip() for p in line.split('|')]
        # Expected format: timestamp | user | resource | tokens tokens | ip
        if len(parts) >= 5:
            tokens_str = parts[3].lower().replace('tokens', '').strip()
            try:
                tokens = int(tokens_str)
            except ValueError:
                tokens = 0
            
            raw['timestamp'] = parts[0].replace(' ', 'T')
            raw['user'] = parts[1]
            raw['resource'] = parts[2]
            raw['tokens'] = tokens
            raw['ip'] = parts[4]
            raw['action'] = 'access'
            return _normalize_entry(raw)

    # Extract timestamp
    ts_match = _TEXT_LOG_TIMESTAMP_RE.match(line)
    if ts_match:
        raw['timestamp'] = ts_match.group(1).replace(' ', 'T')

    # Extract log level
    level_match = _TEXT_LOG_LEVEL_RE.search(line)
    if level_match:
        raw['log_level'] = level_match.group(1).upper()

    # Extract all key=value pairs
    kv_pairs = _KEY_VALUE_RE.findall(line)
    for key, value in kv_pairs:
        raw[key.lower()] = value

    # Must have at least a timestamp or a user to be useful
    if 'timestamp' not in raw and 'user' not in raw:
        logger.debug("Text line has no timestamp or user; skipping: %s", line[:80])
        return None

    return _normalize_entry(raw)


def parse_csv_line(
    line: str,
    headers: List[str],
) -> Optional[Dict[str, Any]]:
    """Parse a CSV data line using the provided headers.

    Args:
        line: A single CSV data line (not the header row).
        headers: List of column header names (lowercase) from the first row.

    Returns:
        A normalized log entry dictionary, or None if parsing fails.
    """
    if not headers:
        logger.warning("No CSV headers provided; cannot parse line")
        return None

    try:
        reader = csv.reader(io.StringIO(line))
        values: List[str] = next(reader)
    except (csv.Error, StopIteration) as exc:
        logger.warning("Failed to parse CSV line: %s", exc)
        return None

    if len(values) != len(headers):
        logger.warning(
            "CSV column count mismatch: expected %d, got %d",
            len(headers), len(values),
        )
        # Try to parse what we can
        if len(values) < len(headers):
            values.extend([''] * (len(headers) - len(values)))
        else:
            values = values[:len(headers)]

    raw: Dict[str, Any] = {
        headers[i]: values[i].strip() for i in range(len(headers))
    }

    return _normalize_entry(raw)


def _normalize_entry(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a parsed log entry dictionary to the common schema.

    Maps known field name variants to the canonical schema keys and
    applies sensible defaults for any missing fields.

    Args:
        raw: A raw dictionary parsed from any supported log format.

    Returns:
        A dictionary conforming to the common log entry schema with all
        required fields populated.
    """
    # Field name aliases for flexible mapping
    _ALIASES: Dict[str, List[str]] = {
        'timestamp': ['timestamp', 'time', 'ts', 'datetime', 'date'],
        'user': ['user', 'username', 'user_name', 'uid', 'account', 'admin'],
        'role': ['role', 'user_role', 'access_level', 'privilege'],
        'ip': ['ip', 'ip_address', 'source_ip', 'client_ip', 'addr'],
        'action': ['action', 'event', 'operation', 'activity', 'type'],
        'resource': ['resource', 'target', 'destination', 'endpoint', 'path'],
        'tokens': ['tokens', 'token_count', 'token_usage', 'usage', 'cumulative', 'tokens_used'],
        'status': ['status', 'result', 'outcome', 'state'],
        'details': ['details', 'message', 'msg', 'description', 'info', 'model'],
    }

    normalized: Dict[str, Any] = {}
    metadata = raw.get('metadata')

    for canonical, aliases in _ALIASES.items():
        value: Any = None
        for alias in aliases:
            if alias in raw:
                value = raw[alias]
                break
            elif isinstance(metadata, dict) and alias in metadata:
                value = metadata[alias]
                break
        if value is not None:
            normalized[canonical] = value
        else:
            normalized[canonical] = _SCHEMA_DEFAULTS[canonical]

    # Ensure tokens is int
    try:
        normalized['tokens'] = int(normalized['tokens'])
    except (ValueError, TypeError):
        normalized['tokens'] = 0

    # If details field has a model name, preserve it
    if 'model' in raw and normalized['details'] == '':
        normalized['details'] = f"model={raw['model']}"

    return normalized
