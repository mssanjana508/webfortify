"""
WEBFORTIFY - Real-time Communication & Progress Streaming Subsystem
Provides Flask-SocketIO WebSocket support and Server-Sent Events (SSE) streaming
for streaming genuine live scan progress, stage changes, and detected findings to the frontend.
"""

import time
import json
import queue
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("webfortify.realtime")

# Active subscriber queues for Server-Sent Events (SSE)
_scan_subscribers: Dict[str, list] = {}

# Flask-SocketIO optional binding
socketio = None
try:
    from flask_socketio import SocketIO, emit, join_room, leave_room
    socketio = SocketIO(cors_allowed_origins="*", async_mode="threading")
    logger.info("Flask-SocketIO loaded successfully.")
except ImportError:
    socketio = None
    logger.info("Flask-SocketIO not installed; SSE and HTTP stage streaming active.")


def init_socketio(app):
    """Initializes SocketIO if available."""
    global socketio
    if socketio is not None:
        try:
            socketio.init_app(app)
            logger.info("SocketIO initialized with Flask application.")
        except Exception as e:
            logger.warning(f"Could not bind SocketIO to app: {e}")


def broadcast_scan_progress(
    scan_id: str,
    progress: int,
    stage: str,
    status: str = "scanning",
    findings_count: int = 0,
    recent_finding: Optional[Dict[str, Any]] = None
):
    """
    Broadcasts real-time scan progress to all connected frontend clients
    via Socket.IO (WebSockets) and SSE subscriber channels.
    """
    payload = {
        "scan_id": scan_id,
        "progress": progress,
        "stage": stage,
        "status": status,
        "findings_count": findings_count,
        "recent_finding": recent_finding,
        "timestamp": time.time()
    }

    # 1. Emit via Flask-SocketIO if available
    if socketio is not None:
        try:
            socketio.emit("scan_progress", payload, room=scan_id)
            socketio.emit("scan_progress", payload)  # Broadcast to global dashboard as well
        except Exception as e:
            logger.debug(f"SocketIO emit warning: {e}")

    # 2. Push to SSE queues
    if scan_id in _scan_subscribers:
        dead_queues = []
        for q in _scan_subscribers[scan_id]:
            try:
                q.put_nowait(payload)
            except Exception:
                dead_queues.append(q)
        for dq in dead_queues:
            _scan_subscribers[scan_id].remove(dq)


def subscribe_scan_stream(scan_id: str) -> queue.Queue:
    """Subscribes a client to SSE updates for a specific scan."""
    q = queue.Queue(maxsize=100)
    if scan_id not in _scan_subscribers:
        _scan_subscribers[scan_id] = []
    _scan_subscribers[scan_id].append(q)
    return q


def unsubscribe_scan_stream(scan_id: str, q: queue.Queue):
    """Unsubscribes a client from scan updates."""
    if scan_id in _scan_subscribers and q in _scan_subscribers[scan_id]:
        _scan_subscribers[scan_id].remove(q)
        if not _scan_subscribers[scan_id]:
            _scan_subscribers.pop(scan_id, None)
