"""
routes.py
=========
REST API endpoints for the IoT sandbox backend.

All endpoints:
  - Use proper error handling
  - Return 200 with empty data if no records
  - Include CORS headers
  - Log all requests
"""

import os
import csv
import time
import json
import logging
import uuid
import http
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List

from flask import Blueprint, request, jsonify
from flask_cors import CORS
import numpy as np


def _print_banner(title: str, lines: list[str]):
    separator = "=" * 60
    print(separator)
    print(title)
    print(separator)
    for line in lines:
        print(line)
    print(separator)


def _api_status_text(code: int) -> str:
    return http.client.responses.get(code, "")


def _log_api_response(endpoint: str, status_code: int, extra: list[str] | None = None):
    status_text = _api_status_text(status_code)
    lines = [
        f"Endpoint    : {endpoint}",
        f"Status      : {status_code} {status_text}",
    ]
    if extra:
        lines.extend(extra)
    _print_banner("🌐 API RESPONSE", lines)

# ── Optional: other modules ────────────────────────────────────
try:
    from mqtt_handler import (
        is_connected as mqtt_connected,
        get_device_status,
        append_flow,
        append_sensor,
        publish_command,
    )
except ImportError:
    def mqtt_connected():
        return False
    def get_device_status(device_id=None):
        return {}
    def append_flow(data):
        return False
    def append_sensor(data):
        return False
    def publish_command(device_id, command):
        return False

try:
    from block_manager import get_block_manager
except ImportError:
    def get_block_manager():
        return None

try:
    from anomaly_detector import get_detector
    _has_detector = True
except ImportError:
    _has_detector = False

# ── Logging ────────────────────────────────────────────────────
log = logging.getLogger("routes")

# ── Blueprint setup ────────────────────────────────────────────
api_bp = Blueprint("api", __name__)
CORS(api_bp, resources={r"/*": {"origins": "*"}})

BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"
DATASET_DIR = BASE_DIR / "dataset"
REALTIME_CSV = DATASET_DIR / "realtime_esp32.csv"
SENSOR_CSV = DATASET_DIR / "esp32_sensors.csv"


def _read_csv_rows(path: Path, n=None):
    if not path.exists():
        return []
    try:
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        if n is None:
            return rows
        return rows[-n:] if rows else []
    except Exception:
        return []


def get_recent_flows(n=100):
    return _read_csv_rows(REALTIME_CSV, n)


def get_recent_sensors(n=30):
    return _read_csv_rows(SENSOR_CSV, n)


def get_flow_stats():
    rows = _read_csv_rows(REALTIME_CSV)
    total = len(rows)
    attacks = sum(1 for row in rows if str(row.get("decision", "")).upper() == "ATTACK")
    normal = total - attacks
    percent = round((attacks / total) * 100, 2) if total else 0.0
    return {
        "total_flows": total,
        "attack_count": attacks,
        "normal_count": normal,
        "attack_percentage": percent,
    }


def get_sensor_stats():
    rows = _read_csv_rows(SENSOR_CSV)
    total = len(rows)
    temps = [float(r.get("temperature", 0) or 0) for r in rows if r.get("temperature") is not None]
    hums = [float(r.get("humidity", 0) or 0) for r in rows if r.get("humidity") is not None]
    return {
        "total_readings": total,
        "avg_temperature": round(sum(temps) / len(temps), 1) if temps else 0.0,
        "avg_humidity": round(sum(hums) / len(hums), 1) if hums else 0.0,
        "alerts": sum(1 for r in rows if float(r.get("temperature", 0) or 0) > 38.0 or float(r.get("humidity", 0) or 0) > 80.0),
    }


def _get_csv_info(path: Path) -> dict:
    if not path.exists():
        return {
            "exists": False,
            "rows": 0,
            "size_bytes": 0,
            "path": str(path),
        }
    try:
        with open(path, newline="", encoding="utf-8") as f:
            rows = sum(1 for _ in csv.DictReader(f))
        return {
            "exists": True,
            "rows": rows,
            "size_bytes": path.stat().st_size,
            "path": str(path),
        }
    except Exception:
        return {
            "exists": True,
            "rows": 0,
            "size_bytes": path.stat().st_size if path.exists() else 0,
            "path": str(path),
            "error": "failed to inspect file",
        }


def _normalize_device_status(status: dict) -> dict:
    if not isinstance(status, dict):
        return status
    now = time.time()
    last_seen = float(status.get("last_seen") or now)
    if last_seen <= 0:
        last_seen = now
    age = now - last_seen
    normalized = dict(status)
    normalized["last_seen_secs"] = int(age)
    if age < 60:
        normalized["status"] = "CONNECTED"
    else:
        normalized["status"] = "DISCONNECTED"
    return normalized




# ── Session stats ──────────────────────────────────────────────
_stats = {
    "total_requests": 0,
    "start_time": datetime.utcnow().isoformat() + "Z",
    "last_request": None,
}


# ═════════════════════════════════════════════════════════════════
# HEALTH & STATUS
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    try:
        response = jsonify({
            "status": "healthy",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "mqtt_connected": mqtt_connected(),
            "uptime_sec": int(time.time()),
        })
        _log_api_response("/api/health", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /health error: %s", e)
        _log_api_response("/api/health", 500, [f"Error       : {e}"])
        return jsonify({"status": "error", "detail": str(e)}), 500


@api_bp.route("/", methods=["GET"])
def root():
    """Root endpoint - API info."""
    try:
        response = jsonify({
            "service": "IoT Sandbox Backend",
            "version": "1.0",
            "endpoints": [
                "GET  /api/health",
                "GET  /api/stats",
                "GET  /api/flows/recent?n=100",
                "GET  /api/flows/attacks?n=100",
                "GET  /api/sensor/recent?n=30",
                "GET  /api/sensor/stats",
                "GET  /api/device/status",
                "GET  /api/device/status/<device_id>",
                "GET  /api/mirror/history?limit=50",
                "GET  /api/service/status",
                "POST /api/flows/ingest",
                "POST /api/sensors/ingest",
            ],
            "mqtt_connected": mqtt_connected(),
        })
        _log_api_response("/api/", 200)
        return response, 200
    except Exception as e:
        log.error("❌  / error: %s", e)
        _log_api_response("/api/", 500, [f"Error       : {e}"])
        return jsonify({"status": "error", "detail": str(e)}), 500


# ═════════════════════════════════════════════════════════════════
# STATISTICS
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/stats", methods=["GET"])
def stats():
    """Overall system statistics."""
    try:
        flow_stats = get_flow_stats()
        sensor_stats = get_sensor_stats()
        device_status = get_device_status()

        # Build device status summary
        esp32_status = "UNKNOWN"
        esp32_last_seen_secs = None

        if device_status:
            latest_device = max(
                device_status.values(),
                key=lambda d: float(d.get("last_seen") or 0.0),
                default={},
            )
            if latest_device:
                normalized = _normalize_device_status(latest_device)
                esp32_status = normalized.get("status", "UNKNOWN")
                esp32_last_seen_secs = normalized.get("last_seen_secs")

                if esp32_status not in {"CONNECTED", "DISCONNECTED"}:
                    esp32_status = "UNKNOWN"

        response = jsonify({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "flows": flow_stats,
            "sensors": sensor_stats,
            "mqtt_connected": mqtt_connected(),
            "device_status": device_status,
            "esp32_status": esp32_status,
            "esp32_last_seen_secs": esp32_last_seen_secs,
            "total_requests_processed": _stats["total_requests"],
            "backend_uptime_sec": int(time.time()),
        })
        _log_api_response("/api/stats", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /stats error: %s", e)
        _log_api_response("/api/stats", 200, [f"Error       : {e}"])
        return jsonify({
            "flows": {"total_flows": 0, "attack_count": 0, "normal_count": 0},
            "sensors": {"total_readings": 0},
            "esp32_status": "UNKNOWN",
            "error": str(e)
        }), 200  # Return 200 even on error (graceful degradation)


@api_bp.route("/service/status", methods=["GET"])
def service_status():
    """Return backend service health and runtime state."""
    try:
        response = jsonify({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "backend": {
                "status": "running",
                "version": "1.0",
                "uptime_sec": int(time.time()),
            },
            "mqtt": {
                "connected": mqtt_connected(),
                "broker": {
                    "host": os.getenv("MQTT_BROKER_HOST", os.getenv("MQTT_BROKER", "localhost")),
                    "port": int(os.getenv("MQTT_BROKER_PORT", 1883)),
                },
            },
            "csv": {
                "realtime": _get_csv_info(REALTIME_CSV),
                "sensor": _get_csv_info(SENSOR_CSV),
            },
            "device_status": get_device_status(),
        })
        _log_api_response("/api/service/status", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /service/status error: %s", e)
        _log_api_response("/api/service/status", 500, [f"Error       : {e}"])
        return jsonify({"status": "error", "detail": str(e)}), 500


# ═════════════════════════════════════════════════════════════════
# FLOW DATA
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/flows/recent", methods=["GET"])
def flows_recent():
    """Get recent network flows."""
    try:
        n = int(request.args.get("n", 100))
        n = min(n, 1000)  # Limit to 1000 rows
        flows = get_recent_flows(n=n)

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(flows),
            "flows": flows,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/flows/recent", 200, [f"Query n     : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /flows/recent error: %s", e)
        _log_api_response("/api/flows/recent", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "flows": [],
            "error": str(e)
        }), 200


@api_bp.route("/flows/attacks", methods=["GET"])
def flows_attacks():
    """Get recent attacks (flows with decision=ATTACK)."""
    try:
        n = int(request.args.get("n", 100))
        n = min(n, 1000)
        all_flows = get_recent_flows(n=n)

        # Filter for attacks
        attacks = [
            f for f in all_flows
            if "ATTACK" in str(f.get("decision", "")).upper()
        ]

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(attacks),
            "attacks": attacks,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/flows/attacks", 200, [f"Query n     : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /flows/attacks error: %s", e)
        _log_api_response("/api/flows/attacks", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "attacks": [],
            "error": str(e)
        }), 200


@api_bp.route("/realtime", methods=["GET"])
def realtime():
    """Alias for /api/flows/recent."""
    return flows_recent()


@api_bp.route("/normal", methods=["GET"])
def normal():
    """Alias for normal flows from the recent list."""
    try:
        n = int(request.args.get("n", 100))
        n = min(n, 1000)
        flows = get_recent_flows(n=n * 2)
        normals = [f for f in flows if str(f.get("decision", "")).upper() != "ATTACK"]

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(normals),
            "flows": normals,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/normal", 200, [f"Query n     : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /normal error: %s", e)
        _log_api_response("/api/normal", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "flows": [],
            "error": str(e)
        }), 200


# ═════════════════════════════════════════════════════════════════
# SENSOR DATA
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/sensor/recent", methods=["GET"])
def sensor_recent():
    """Get recent sensor readings."""
    try:
        n = int(request.args.get("n", 30))
        n = min(n, 1000)
        sensors = get_recent_sensors(n=n)

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(sensors),
            "sensors": sensors,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/sensor/recent", 200, [f"Query n     : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /sensor/recent error: %s", e)
        _log_api_response("/api/sensor/recent", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "sensors": [],
            "error": str(e)
        }), 200


@api_bp.route("/sensor/stats", methods=["GET"])
def sensor_stats():
    """Get sensor statistics."""
    try:
        stats = get_sensor_stats()

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            **stats,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/sensor/stats", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /sensor/stats error: %s", e)
        _log_api_response("/api/sensor/stats", 500, [f"Error       : {e}"])
        return jsonify({
            "total_readings": 0,
            "avg_temperature": 0.0,
            "avg_humidity": 0.0,
            "error": str(e)
        }), 200


# ═════════════════════════════════════════════════════════════════
# ALERTS & SECURITY
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/mirror/history", methods=["GET"])
def mirror_history():
    """Get recent mirror/attack history from realtime flow storage."""
    try:
        n = int(request.args.get("limit", 50))
        n = min(n, 1000)
        flows = get_recent_flows(n=n * 3)
        snapshots = [
            f for f in flows
            if str(f.get("decision", "")).upper() == "ATTACK"
               or str(f.get("mirror_status", "")).strip()
               or str(f.get("sandbox_decision", "")).strip()
        ][-n:]

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(snapshots),
            "mirrors": snapshots,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/mirror/history", 200, [f"Limit       : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /mirror/history error: %s", e)
        _log_api_response("/api/mirror/history", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "mirrors": [],
            "error": str(e)
        }), 200


@api_bp.route("/alerts/recent", methods=["GET"])
def alerts_recent():
    """Get recent security alerts (ATTACK flows from realtime_esp32.csv)."""
    try:
        n = int(request.args.get("n", 50))
        n = min(n, 1000)
        
        # Get recent flows and filter for ATTACK decisions
        flows = get_recent_flows(n=n*2)  # Get more to have enough after filtering
        alerts = [f for f in flows if f.get("decision") == "ATTACK"][-n:]

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(alerts),
            "alerts": alerts,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/alerts/recent", 200, [f"Query n     : {n}"])
        return response, 200
    except Exception as e:
        log.error("❌  /alerts/recent error: %s", e)
        _log_api_response("/api/alerts/recent", 500, [f"Error       : {e}"])
        return jsonify({
            "count": 0,
            "alerts": [],
            "error": str(e)
        }), 200


# ═════════════════════════════════════════════════════════════════
# COMMAND MANAGEMENT

@api_bp.route("/commands/create", methods=["POST"])
def create_command():
    """Create a new blocking command for a device."""
    try:
        bm = get_block_manager()
        if bm is None:
            raise RuntimeError("Block manager unavailable")

        data = request.get_json(force=True, silent=True) or {}
        device_id = data.get("device_id")
        action = data.get("action")
        target = data.get("target")
        reason = data.get("reason") or "manual command"
        attack_data = data.get("attack_data") or {}

        if not device_id or not action or not target:
            return jsonify({"error": "device_id, action, and target are required"}), 400

        cmd = bm.create_command(
            device_id=device_id,
            action=action,
            target=target,
            reason=reason,
            attack_data=attack_data,
            status="PENDING",
        )

        if publish_command(device_id, cmd.to_dict()):
            bm.mark_sent(cmd.cmd_id)
            cmd.status = "SENT"
        
        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        _log_api_response("/api/commands/create", 201, [f"Device      : {device_id}", f"Command     : {cmd.cmd_id}"])
        return jsonify({"command": cmd.to_dict()}), 201
    except Exception as e:
        log.error("❌  /commands/create error: %s", e)
        _log_api_response("/api/commands/create", 500, [f"Error       : {e}"])
        return jsonify({"error": str(e)}), 500


@api_bp.route("/commands/pending/<device_id>", methods=["GET"])
def pending_commands(device_id: str):
    """Return pending commands for a device and mark them as sent."""
    try:
        bm = get_block_manager()
        if bm is None:
            raise RuntimeError("Block manager unavailable")

        commands = bm.get_pending_commands(device_id)
        if commands:
            for cmd in commands:
                bm.mark_sent(cmd.cmd_id)

        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "device_id": device_id,
            "count": len(commands),
            "commands": [cmd.to_dict() for cmd in commands],
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/commands/pending", 200, [f"Device      : {device_id}", f"Count       : {len(commands)}"])
        return response, 200
    except Exception as e:
        log.error("❌  /commands/pending/%s error: %s", device_id, e)
        _log_api_response("/api/commands/pending", 500, [f"Error       : {e}"])
        return jsonify({"device_id": device_id, "count": 0, "commands": [], "error": str(e)}), 500


@api_bp.route("/commands/<cmd_id>/confirm", methods=["POST"])
def confirm_command(cmd_id: str):
    """Confirm command execution from a device."""
    try:
        bm = get_block_manager()
        if bm is None:
            raise RuntimeError("Block manager unavailable")

        data = request.get_json(force=True, silent=True) or {}
        status = str(data.get("status", "EXECUTED")).upper()
        duration = float(data.get("duration_sec", 0) or 0)
        reason = data.get("reason", "")

        if status == "EXECUTED":
            bm.mark_executed(cmd_id, duration)
        elif status == "FAILED":
            bm.mark_failed(cmd_id, reason)
        else:
            return jsonify({"error": "status must be EXECUTED or FAILED"}), 400

        command = bm.get_command(cmd_id)
        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        _log_api_response(f"/api/commands/{cmd_id}/confirm", 200, [f"Command     : {cmd_id}", f"Status      : {status}"])
        return jsonify({"command": command.to_dict() if command else None, "status": status}), 200
    except Exception as e:
        log.error("❌  /commands/%s/confirm error: %s", cmd_id, e)
        _log_api_response(f"/api/commands/{cmd_id}/confirm", 500, [f"Error       : {e}"])
        return jsonify({"error": str(e)}), 500


@api_bp.route("/blocks/history", methods=["GET"])
def blocks_history():
    """Return executed and failed block history."""
    try:
        device_id = request.args.get("device_id")
        limit = int(request.args.get("limit", 50))
        limit = min(limit, 1000)

        bm = get_block_manager()
        if bm is None:
            raise RuntimeError("Block manager unavailable")

        history = bm.get_block_history(device_id=device_id, limit=limit)
        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        response = jsonify({
            "count": len(history),
            "history": history,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/blocks/history", 200, [f"Device      : {device_id}", f"Limit       : {limit}"])
        return response, 200
    except Exception as e:
        log.error("❌  /blocks/history error: %s", e)
        _log_api_response("/api/blocks/history", 500, [f"Error       : {e}"])
        return jsonify({"count": 0, "history": [], "error": str(e)}), 500


@api_bp.route("/blocks/summary", methods=["GET"])
def blocks_summary():
    """Return a summary of blocking command state."""
    try:
        bm = get_block_manager()
        if bm is None:
            raise RuntimeError("Block manager unavailable")

        summary = bm.get_summary()
        _stats["total_requests"] += 1
        _stats["last_request"] = datetime.utcnow().isoformat() + "Z"

        _log_api_response("/api/blocks/summary", 200)
        return jsonify({"summary": summary, "timestamp": datetime.utcnow().isoformat() + "Z"}), 200
    except Exception as e:
        log.error("❌  /blocks/summary error: %s", e)
        _log_api_response("/api/blocks/summary", 500, [f"Error       : {e}"])
        return jsonify({"summary": {}, "error": str(e)}), 500


# ═════════════════════════════════════════════════════════════════
# DEVICE STATUS
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/device/status", methods=["GET"])
def device_status_all():
    """Get status of all devices."""
    try:
        status = get_device_status()
        response = jsonify({
            "devices": status,
            "count": len(status),
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response("/api/device/status", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /device/status error: %s", e)
        _log_api_response("/api/device/status", 500, [f"Error       : {e}"])
        return jsonify({
            "devices": {},
            "count": 0,
            "error": str(e)
        }), 200


@api_bp.route("/device/status/<device_id>", methods=["GET"])
def device_status_single(device_id: str):
    """Get status of a specific device."""
    try:
        status = get_device_status(device_id)
        response = jsonify({
            "device_id": device_id,
            "status": status,
            "timestamp": datetime.utcnow().isoformat() + "Z",
        })
        _log_api_response(f"/api/device/status/{device_id}", 200)
        return response, 200
    except Exception as e:
        log.error("❌  /device/status/%s error: %s", device_id, e)
        _log_api_response(f"/api/device/status/{device_id}", 500, [f"Error       : {e}"])
        return jsonify({
            "device_id": device_id,
            "status": {},
            "error": str(e)
        }), 200


# ═════════════════════════════════════════════════════════════════
# DATA INGESTION (HTTP fallback if MQTT unavailable)
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/flows/ingest", methods=["POST"])
def ingest_flow():
    """Ingest flow data via HTTP (fallback for MQTT)."""
    try:
        data = request.get_json(force=True, silent=True) or {}
        if not data:
            return jsonify({"error": "invalid JSON"}), 400

        # Add timestamp if missing
        if "timestamp" not in data:
            data["timestamp"] = datetime.utcnow().isoformat() + "Z"

        if append_flow(data):
            _stats["total_requests"] += 1
            response = jsonify({
                "status": "stored",
                "device_id": data.get("device_id"),
                "timestamp": data.get("timestamp"),
            })
            _log_api_response("/api/flows/ingest", 201, [f"Device      : {data.get('device_id')}"])
            return response, 201
        else:
            _log_api_response("/api/flows/ingest", 500, ["Error       : failed to store"])
            return jsonify({"error": "failed to store"}), 500

    except Exception as e:
        log.error("❌  /flows/ingest error: %s", e)
        _log_api_response("/api/flows/ingest", 400, [f"Error       : {e}"])
        return jsonify({"error": str(e)}), 400


@api_bp.route("/sensors/ingest", methods=["POST"])
def ingest_sensor():
    """Ingest sensor data via HTTP (fallback for MQTT)."""
    try:
        data = request.get_json(force=True, silent=True) or {}
        if not data:
            return jsonify({"error": "invalid JSON"}), 400

        # Add timestamp if missing
        if "timestamp" not in data:
            data["timestamp"] = datetime.utcnow().isoformat() + "Z"

        if append_sensor(data):
            _stats["total_requests"] += 1
            response = jsonify({
                "status": "stored",
                "device_id": data.get("device_id"),
                "timestamp": data.get("timestamp"),
            })
            _log_api_response("/api/sensors/ingest", 201, [f"Device      : {data.get('device_id')}"])
            return response, 201
        else:
            _log_api_response("/api/sensors/ingest", 500, ["Error       : failed to store"])
            return jsonify({"error": "failed to store"}), 500

    except Exception as e:
        log.error("❌  /sensors/ingest error: %s", e)
        _log_api_response("/api/sensors/ingest", 400, [f"Error       : {e}"])
        return jsonify({"error": str(e)}), 400


# ═════════════════════════════════════════════════════════════════
# BACKWARD COMPATIBILITY
# ═════════════════════════════════════════════════════════════════

@api_bp.route("/predict", methods=["POST"])
def predict():
    """
    Legacy prediction endpoint.
    For compatibility with old code.
    """
    try:
        data = request.get_json(force=True, silent=True) or {}
        if not data:
            _log_api_response("/api/predict", 400, ["Error       : invalid JSON"])
            return jsonify({"error": "invalid JSON"}), 400

        # Try to ingest as flow
        if "duration" in data:
            ingest_flow()

        # Return mock response if detector not available
        if not _has_detector:
            response = jsonify({
                "status": "ok",
                "is_attack": data.get("is_attack", False),
                "confidence": 0.5,
                "probability": 0.5,
            })
            _log_api_response("/api/predict", 200, [f"Device      : {data.get('device_id', 'unknown')} ", "Legacy path"])
            return response, 200

        response = jsonify({
            "status": "received",
            "device_id": data.get("device_id", "unknown"),
        })
        _log_api_response("/api/predict", 200, [f"Device      : {data.get('device_id', 'unknown')}"])
        return response, 200

    except Exception as e:
        log.error("❌  /predict error: %s", e)
        return jsonify({"error": str(e)}), 400


@api_bp.errorhandler(404)
def not_found(error):
    """Handle 404 errors gracefully."""
    response = jsonify({
        "error": "endpoint not found",
        "available_endpoints": [
            "/api/health",
            "/api/stats",
            "/api/flows/recent",
            "/api/flows/attacks",
            "/api/sensor/recent",
            "/api/sensor/stats",
            "/api/alerts/recent",
            "/api/commands/pending/<device_id>",
            "/api/commands/create",
            "/api/commands/<cmd_id>/confirm",
            "/api/blocks/history",
            "/api/blocks/summary",
            "/api/device/status",
            "/api/flows/ingest",
            "/api/sensors/ingest",
        ]
    })
    _log_api_response("/api/404", 404)
    return response, 404


@api_bp.errorhandler(500)
def internal_error(error):
    """Handle 500 errors gracefully."""
    log.error("❌  Internal server error: %s", error)
    _log_api_response("/api/500", 500, [f"Error       : {error}"])
    return jsonify({
        "error": "internal server error",
        "detail": str(error) if hasattr(error, 'description') else "Unknown error"
    }), 500


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("This module should be imported, not run directly.")
