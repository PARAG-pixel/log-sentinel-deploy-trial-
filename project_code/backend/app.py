"""FastAPI application for SentinelAI log analysis and security monitoring.

Provides REST API endpoints for log file upload and analysis, demo data
generation, admin management, settings configuration, and a WebSocket
endpoint for live log streaming with real-time alerting.
"""

import os
import sys
import json
import tempfile
import logging
from typing import Dict, List, Any, Optional, Set
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from dotenv import load_dotenv
from fastapi import (
    FastAPI,
    UploadFile,
    File,
    WebSocket,
    WebSocketDisconnect,
    HTTPException,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# Add parent directory to path for imports when running from backend/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Config, load_config
from sanitizer import sanitize_filename, sanitize_log_content, sanitize_username
from log_parser import stream_log_lines, detect_format
from analyzers.access_analyzer import detect_unauthorized_access, get_access_summary
from analyzers.token_analyzer import (
    aggregate_token_usage,
    check_thresholds,
    get_top_consumers,
    get_usage_timeline,
    get_model_breakdown,
)
from demo_generator import generate_demo_logs

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Load environment and configuration
# ---------------------------------------------------------------------------
load_dotenv()
config: Config = load_config()

# ---------------------------------------------------------------------------
# Pydantic request/response models
# ---------------------------------------------------------------------------


class SettingsUpdate(BaseModel):
    """Request model for updating application settings.

    Attributes:
        token_threshold: New token threshold per user per day.
        restricted_resources: Updated list of restricted resource names.
    """

    token_threshold: Optional[int] = None
    restricted_resources: Optional[List[str]] = None


class AdminAdd(BaseModel):
    """Request model for adding a new admin user.

    Attributes:
        username: The username to grant admin privileges.
    """

    username: str


# ---------------------------------------------------------------------------
# WebSocket connection manager
# ---------------------------------------------------------------------------


class ConnectionManager:
    """Manages active WebSocket connections for live log streaming.

    Maintains a set of active connections and provides broadcast
    capabilities for real-time alert distribution.
    """

    def __init__(self) -> None:
        """Initialize with an empty set of active connections."""
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        """Accept and register a new WebSocket connection.

        Args:
            websocket: The WebSocket connection to accept.
        """
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(
            "WebSocket connected. Active connections: %d",
            len(self.active_connections),
        )

    def disconnect(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection from the active set.

        Args:
            websocket: The WebSocket connection to remove.
        """
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        logger.info(
            "WebSocket disconnected. Active connections: %d",
            len(self.active_connections),
        )

    async def broadcast(self, message: Dict[str, Any]) -> None:
        """Broadcast a JSON message to all active WebSocket connections.

        Connections that fail during send are removed silently.

        Args:
            message: The dictionary to serialize and send as JSON.
        """
        disconnected: List[WebSocket] = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except (WebSocketDisconnect, RuntimeError) as exc:
                logger.warning("Broadcast failed for a connection: %s", exc)
                disconnected.append(connection)
        for conn in disconnected:
            self.disconnect(conn)


ws_manager = ConnectionManager()


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
    """Application lifespan context manager for startup/shutdown logging.

    Args:
        app: The FastAPI application instance.

    Yields:
        Control to the application runtime.
    """
    logger.info("SentinelAI starting up — host=%s port=%d", config.HOST, config.PORT)
    logger.info("Default admins: %s", config.DEFAULT_ADMINS)
    logger.info("Token threshold: %d", config.TOKEN_THRESHOLD)
    yield
    logger.info("SentinelAI shutting down")


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SentinelAI",
    description="Log analysis & security monitoring dashboard API",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow all origins for hackathon
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Helper: run the full analysis pipeline on a list of entries
# ---------------------------------------------------------------------------


def _run_analysis(
    entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Run the full analysis pipeline on a list of log entries.

    Performs unauthorized access detection, token aggregation,
    threshold checking, and timeline/model breakdowns.

    Args:
        entries: List of normalized log entry dictionaries.

    Returns:
        A dictionary containing all analysis results.
    """
    access_alerts: List[Dict[str, Any]] = detect_unauthorized_access(entries, config)
    access_summary: Dict[str, Any] = get_access_summary(access_alerts)

    token_usage: Dict[str, Dict[str, Any]] = aggregate_token_usage(entries)
    threshold_alerts: List[Dict[str, Any]] = check_thresholds(
        token_usage, config.TOKEN_THRESHOLD
    )
    top_consumers: List[Dict[str, Any]] = get_top_consumers(token_usage)
    usage_timeline: List[Dict[str, Any]] = get_usage_timeline(entries)
    model_breakdown: Dict[str, Any] = get_model_breakdown(entries)

    return {
        'access_alerts': access_alerts,
        'unauthorized_access': access_alerts,  # Frontend compatible key
        'access_summary': access_summary,
        'token_usage': token_usage,
        'threshold_alerts': threshold_alerts,
        'token_warnings': threshold_alerts,  # Frontend compatible key
        'top_consumers': top_consumers,
        'usage_timeline': usage_timeline,
        'model_breakdown': model_breakdown,
        'config': {
            'token_threshold': config.TOKEN_THRESHOLD,
            'restricted_resources': sorted(list(config.RESTRICTED_RESOURCES)),
        },
    }


# ---------------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/health")
async def health_check() -> Dict[str, Any]:
    """Health check endpoint.

    Returns:
        A dictionary with status, current timestamp, and version.
    """
    return {
        'status': 'healthy',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'version': '1.0.0',
    }


@app.post("/api/analyze")
async def analyze_log_file(
    file: UploadFile = File(...),
) -> Dict[str, Any]:
    """Upload and analyze a log file.

    Accepts a multipart file upload, validates size, detects format,
    streams and parses entries, and runs the full analysis pipeline.

    Args:
        file: The uploaded log file (multipart/form-data).

    Returns:
        A JSON response with file info and complete analysis results.

    Raises:
        HTTPException: 400 if filename is invalid, 413 if file is too large,
            422 if file cannot be parsed.
    """
    # Validate filename
    try:
        safe_name: str = sanitize_filename(file.filename or 'upload.log')
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Read file content
    temp_path: Optional[str] = None
    try:
        content: bytes = await file.read()

        # Validate file size
        file_size_mb: float = len(content) / (1024 * 1024)
        if file_size_mb > config.LOG_MAX_SIZE_MB:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"File size {file_size_mb:.1f}MB exceeds maximum "
                    f"{config.LOG_MAX_SIZE_MB}MB"
                ),
            )

        # Write to temp file for streaming parser
        suffix: str = os.path.splitext(safe_name)[1] or '.log'
        fd, temp_path = tempfile.mkstemp(suffix=suffix)
        os.close(fd)

        # Sanitize content
        text_content: str = content.decode('utf-8')
        sanitized_content: str = sanitize_log_content(text_content)

        with open(temp_path, 'w', encoding='utf-8') as fh:
            fh.write(sanitized_content)

        # Detect format and stream-parse
        fmt: str = detect_format(temp_path)
        entries: List[Dict[str, Any]] = list(stream_log_lines(temp_path, fmt))

        if not entries:
            raise HTTPException(
                status_code=422,
                detail="No valid log entries found in the uploaded file",
            )

        # Run analysis
        results: Dict[str, Any] = _run_analysis(entries)

        return {
            'file_info': {
                'name': safe_name,
                'size_bytes': len(content),
                'size_mb': round(file_size_mb, 2),
                'format': fmt,
                'total_entries': len(entries),
            },
            **results,
        }

    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"File is not valid UTF-8 text: {exc}",
        ) from exc
    except OSError as exc:
        logger.error("OS error during file analysis: %s", exc)
        raise HTTPException(
            status_code=500,
            detail=f"Server error processing file: {exc}",
        ) from exc
    finally:
        if temp_path and os.path.exists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError as cleanup_err:
                logger.warning(
                    "Failed to clean up temp file '%s': %s",
                    temp_path, cleanup_err,
                )


@app.get("/api/demo")
async def generate_demo() -> Dict[str, Any]:
    """Generate demo log data and return analysis results.

    Creates 500 realistic log entries using the demo generator
    and runs the full analysis pipeline on them.

    Returns:
        A JSON response with demo file info and complete analysis results.
    """
    entries: List[Dict[str, Any]] = generate_demo_logs(500)
    results: Dict[str, Any] = _run_analysis(entries)

    return {
        'file_info': {
            'name': 'demo_data',
            'size_bytes': 0,
            'size_mb': 0.0,
            'format': 'generated',
            'total_entries': len(entries),
        },
        **results,
    }


@app.post("/api/settings")
async def update_settings(
    settings: SettingsUpdate,
) -> Dict[str, Any]:
    """Update application settings at runtime.

    Allows modification of the token threshold and the set of
    restricted resources.

    Args:
        settings: A SettingsUpdate object with optional fields.

    Returns:
        A dictionary with the updated configuration values.
    """
    if settings.token_threshold is not None:
        if settings.token_threshold <= 0:
            raise HTTPException(
                status_code=400,
                detail="Token threshold must be a positive integer",
            )
        config.TOKEN_THRESHOLD = settings.token_threshold
        logger.info("Updated TOKEN_THRESHOLD to %d", config.TOKEN_THRESHOLD)

    if settings.restricted_resources is not None:
        config.RESTRICTED_RESOURCES = {
            r.strip().lower() for r in settings.restricted_resources if r.strip()
        }
        logger.info(
            "Updated RESTRICTED_RESOURCES to %s", config.RESTRICTED_RESOURCES
        )

    return {
        'token_threshold': config.TOKEN_THRESHOLD,
        'restricted_resources': sorted(config.RESTRICTED_RESOURCES),
        'log_max_size_mb': config.LOG_MAX_SIZE_MB,
    }


@app.get("/api/admins")
async def list_admins() -> Dict[str, Any]:
    """List all current admin users (default and dynamic).

    Returns:
        A dictionary with default, dynamic, and combined admin lists.
    """
    return {
        'default_admins': sorted(config.DEFAULT_ADMINS),
        'dynamic_admins': sorted(config.DYNAMIC_ADMINS),
        'all_admins': sorted(config.get_all_admins()),
    }


@app.post("/api/admins")
async def add_admin(body: AdminAdd) -> Dict[str, Any]:
    """Add a new dynamic admin user.

    Args:
        body: An AdminAdd object containing the username.

    Returns:
        A dictionary confirming the addition and listing updated admins.

    Raises:
        HTTPException: 400 if the username is empty or invalid.
    """
    try:
        sanitized = sanitize_username(body.username)
        config.add_admin(sanitized)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        'message': f"Admin '{sanitized.lower()}' added successfully",
        'all_admins': sorted(config.get_all_admins()),
    }


@app.delete("/api/admins/{name}")
async def remove_admin(name: str) -> Dict[str, Any]:
    """Remove a dynamic admin user.

    Default admins (parag, aliza) cannot be removed.

    Args:
        name: The admin username to remove.

    Returns:
        A dictionary indicating success or failure with updated admin list.

    Raises:
        HTTPException: 400 if the user is a default admin or username is invalid,
            404 if the user is not a dynamic admin.
    """
    try:
        sanitized = sanitize_username(name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    normalized: str = sanitized.lower()

    if normalized in config.DEFAULT_ADMINS:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot remove default admin '{normalized}'",
        )

    removed: bool = config.remove_admin(sanitized)
    if not removed:
        raise HTTPException(
            status_code=404,
            detail=f"Admin '{normalized}' not found in dynamic admins",
        )

    return {
        'message': f"Admin '{normalized}' removed successfully",
        'all_admins': sorted(config.get_all_admins()),
    }


# ---------------------------------------------------------------------------
# Live cumulative token usage tracking for the WebSocket streaming session
_live_token_usage: Dict[str, int] = {}


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket) -> None:
    """WebSocket endpoint for live log streaming and real-time alerting.

    Accepts log entries as JSON messages from clients, parses and
    analyzes them in real-time, and broadcasts any alerts back to
    all connected clients.

    Args:
        websocket: The WebSocket connection instance.
    """
    await ws_manager.connect(websocket)
    try:
        while True:
            raw_data: str = await websocket.receive_text()

            try:
                log_entry: Dict[str, Any] = json.loads(raw_data)
            except json.JSONDecodeError as exc:
                await websocket.send_json({
                    'type': 'error',
                    'message': f'Invalid JSON: {exc}',
                })
                continue

            # Normalize the entry
            from log_parser import _normalize_entry
            normalized: Dict[str, Any] = _normalize_entry(log_entry)

            # Sanitize all string fields to neutralize malicious injections (XSS, scripts, etc.)
            for k, v in list(normalized.items()):
                if isinstance(v, str):
                    normalized[k] = sanitize_log_content(v)

            # Real-time access check
            alerts: List[Dict[str, Any]] = detect_unauthorized_access(
                [normalized], config
            )

            # Broadcast access alerts
            for alert in alerts:
                await ws_manager.broadcast({
                    'type': 'access',
                    'user': alert['user'],
                    'resource': alert['resource'],
                    'severity': alert['severity'],
                    'timestamp': alert['timestamp'],
                })

            # Real-time token check
            tokens: int = 0
            try:
                tokens = int(normalized.get('tokens', 0))
            except (ValueError, TypeError):
                tokens = 0

            user: str = normalized.get('user', 'unknown')
            if tokens > 0 and user != 'unknown' and not config.is_admin(user):
                _live_token_usage[user] = _live_token_usage.get(user, 0) + tokens
                if _live_token_usage[user] >= config.TOKEN_THRESHOLD:
                    await ws_manager.broadcast({
                        'type': 'token',
                        'user': user,
                        'total_tokens': _live_token_usage[user],
                        'threshold': config.TOKEN_THRESHOLD,
                        'timestamp': datetime.now(timezone.utc).isoformat(),
                    })

            response: Dict[str, Any] = {
                'type': 'log_processed',
                'entry': normalized,
                'alerts': alerts,
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }

            await ws_manager.broadcast(response)

    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
        logger.info("WebSocket client disconnected gracefully")
    except RuntimeError as exc:
        ws_manager.disconnect(websocket)
        logger.warning("WebSocket runtime error: %s", exc)


# ---------------------------------------------------------------------------
# Static file mounting (frontend) — must be LAST after all API routes
# ---------------------------------------------------------------------------

_frontend_dir: str = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'frontend'
)
if os.path.isdir(_frontend_dir):
    app.mount(
        "/",
        StaticFiles(directory=_frontend_dir, html=True),
        name="frontend",
    )
    logger.info("Mounted frontend static files from '%s'", _frontend_dir)
else:
    logger.warning(
        "Frontend directory not found at '%s'; static files not mounted",
        _frontend_dir,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    import uvicorn
    uvicorn.run(
        "app:app",
        host=config.HOST,
        port=config.PORT,
        reload=True,
        log_level="info",
    )
