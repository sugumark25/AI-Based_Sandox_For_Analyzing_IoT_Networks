"""
mqtt_handler.py
===============
Centralized MQTT subscriber for the Flask backend.

This module is the single MQTT owner for the backend process.
Do not run legacy `legacy/mqtt_subscriber.LEGACY.py` or other MQTT clients
against the same broker at the same time.

Subscribes to:
  - iot/flows/#       — Network flow data from ESP32
  - iot/sensors/#     — DHT22 sensor readings
  - iot/status/#      — Device status/heartbeat
  - iot/mirror/#      — Mirrored edge samples and metadata
  - iot/block/#       — Block status updates

All data is validated, stored to CSV, and routed into ML inference.
"""

import os
import csv
import json
import logging
import threading
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np

log = logging.getLogger("mqtt_handler")

mqtt_available = True
try:
    import paho.mqtt.client as mqtt
except ImportError:
    log.warning("paho-mqtt not installed; MQTT subscriber disabled. Install with 'pip install paho-mqtt'")
    mqtt_available = False

BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"
SCALER_PATH = MODEL_DIR / "scaler.pkl"

DATASET_DIR = BASE_DIR / "dataset"
DATASET_DIR.mkdir(parents=True, exist_ok=True)
REALTIME_CSV = DATASET_DIR / "realtime_esp32.csv"
SENSOR_CSV = DATASET_DIR / "esp32_sensors.csv"
REALTIME_HEADER = [
    "timestamp", "device_id", "decision", "confidence", "z_score", "ml_probability",
    "duration_s", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts",
    "packet_rate", "byte_rate", "bytes_per_pkt", "payload_ratio",
    "proto_tcp", "proto_udp", "proto_icmp", "conn_ok", "conn_s0", "conn_rej",
    "jitter", "flow_weight", "magnitude", "variance", "logged_in",
    "num_failed_logins", "srv_count",
    "mirror_status", "sandbox_decision", "block_status",
]
SENSOR_HEADER = ["timestamp", "device_id", "temperature", "humidity", "heat_index", "status"]


def _ensure_csv(path: Path, header):
    if not path.exists():
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=header)
            writer.writeheader()


def _append_csv_row(path: Path, header, row: dict) -> bool:
    try:
        _ensure_csv(path, header)
        with open(path, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=header)
            writer.writerow({key: row.get(key, "") for key in header})
        return True
    except Exception as e:
        log.error("❌ CSV write failed: %s", e)
        return False


def _print_banner(title: str, lines: list[str]):
    separator = "=" * 60
    print(separator)
    print(title)
    print(separator)
    for line in lines:
        print(line)
    print(separator)


def _mqtt_log_received(topic: str, device_id: str, message_type: str,
                      decision: str | None = None,
                      packets: int | None = None,
                      z_score: float | None = None,
                      csv_path: str | None = None,
                      storage_status: str | None = None):
    title = "🚨 ATTACK RECEIVED" if decision == "ATTACK" else "📡 MQTT MESSAGE RECEIVED"
    lines = [
        f"Topic       : {topic}",
        f"Device      : {device_id}",
        f"Type        : {message_type}",
    ]
    if decision is not None:
        lines.append(f"Decision    : {decision}")
    if packets is not None:
        lines.append(f"Packets     : {packets}")
    if z_score is not None:
        lines.append(f"Z-Score     : {z_score}")
    if csv_path is not None:
        lines.append("")
        lines.append(f"💾 CSV       : {csv_path}")
    if storage_status is not None:
        lines.append(f"💾 Storage   : {storage_status}")
    _print_banner(title, lines)


def _mqtt_log_error(topic: str, error: str, status: str = "MQTT ERROR"):
    _print_banner("❌ MQTT ERROR", [
        f"Topic       : {topic}",
        f"Error       : {error}",
        f"Status      : {status}",
    ])


def _is_generated_record(payload: dict) -> bool:
    """Reject synthetic or simulator-generated traffic before writing to live CSVs.
    
    Exception: Records marked as ATTACK are always stored (even if from test/simulated sources).
    """
    if not isinstance(payload, dict):
        return True

    # If payload declares an ATTACK, always persist it for audit/analysis
    try:
        decision = str(payload.get("decision", "")).upper()
        if decision == "ATTACK":
            return False  # Don't filter out attacks
    except Exception:
        pass

    # Also allow records with edge_decision=True (edge declared attack)
    if payload.get("edge_decision") is True:
        return False

    device_id = str(payload.get("device_id") or "").strip().upper()
    if any(token in device_id for token in ("SIM", "SIMULATOR", "MOCK", "TEST", "FAKE")):
        return True

    if payload.get("source") in {"simulated", "simulation", "synthetic", "generated"}:
        return True

    if bool(payload.get("generated")) or bool(payload.get("simulated")) or bool(payload.get("synthetic")):
        return True

    return False

# ── Configuration ──────────────────────────────────────────────
MQTT_BROKER_HOST = os.getenv("MQTT_BROKER_HOST", os.getenv("MQTT_BROKER", "localhost"))
MQTT_BROKER_PORT = int(os.getenv("MQTT_BROKER_PORT", 1883))
MQTT_KEEPALIVE = 60

# ── State ──────────────────────────────────────────────────────
_client = None
_client_lock = threading.Lock()
_connected = False
_shutdown_flag = threading.Event()
_device_status = {}  # Track device heartbeats

# ── ML resources ─────────────────────────────────────────────────────
_scaler = None
_detector = None


def _load_ml_models():
    global _scaler, _detector
    if not MODEL_DIR.exists():
        log.warning("ML model directory not found: %s", MODEL_DIR)
        return

    if os.path.exists(SCALER_PATH):
        try:
            _scaler = joblib.load(SCALER_PATH)
            log.info("Loaded scaler from %s", SCALER_PATH)
        except Exception as e:
            log.warning("Failed to load scaler: %s", e)
            _scaler = None
    else:
        log.warning("Scaler file missing: %s", SCALER_PATH)

    try:
        from anomaly_detector import get_detector
        _detector = get_detector()
        log.info("Loaded anomaly detector")
    except Exception as e:
        log.warning("Failed to load anomaly detector: %s", e)
        _detector = None


_load_ml_models()


# ═════════════════════════════════════════════════════════════════
# CALLBACKS
# ═════════════════════════════════════════════════════════════════

def on_connect(client, userdata, flags, rc):
    """Called when MQTT client connects."""
    global _connected
    if rc == 0:
        _connected = True
        log.info("✅ MQTT connected to %s:%s", MQTT_BROKER_HOST, MQTT_BROKER_PORT)
        client.subscribe("iot/flows/#", qos=1)
        client.subscribe("iot/sensors/#", qos=1)
        client.subscribe("iot/status/#", qos=1)
        client.subscribe("iot/mirror/#", qos=1)
        client.subscribe("iot/block/#", qos=1)
    else:
        _connected = False
        log.warning("MQTT connection failed (rc=%d)", rc)


def on_disconnect(client, userdata, rc):
    """Called when MQTT client disconnects."""
    global _connected
    _connected = False
    log.warning("MQTT disconnected (rc=%d); waiting for reconnect", rc)


def on_message(client, userdata, msg):
    """Called when a message is received."""
    topic = msg.topic
    try:
        payload = json.loads(msg.payload.decode("utf-8"))
    except json.JSONDecodeError:
        _mqtt_log_error(topic, "Invalid JSON payload", "MQTT ERROR")
        return
    except Exception as e:
        _mqtt_log_error(topic, str(e), "MQTT ERROR")
        return

    if topic.startswith("iot/flows/"):
        _handle_flow(client, topic, payload)
    elif topic.startswith("iot/sensors/"):
        _handle_sensor(topic, payload)
    elif topic.startswith("iot/status/"):
        _handle_status(topic, payload)
    elif topic.startswith("iot/mirror/"):
        _handle_mirror(topic, payload)
    elif topic.startswith("iot/block/"):
        _handle_block(topic, payload)
    else:
        _mqtt_log_error(topic, "Unknown MQTT topic", "MQTT ERROR")


def on_publish(client, userdata, mid):
    """Called when a message is successfully published."""
    log.debug("📤  Published (mid=%d)", mid)

def publish_to_topic(topic: str, payload, qos: int = 1) -> bool:
    """Publish an MQTT payload to a topic if the client is connected."""
    if not mqtt_available or _client is None:
        log.warning("Cannot publish to %s: MQTT unavailable", topic)
        return False
    if not _connected:
        log.warning("Cannot publish to %s: MQTT not connected", topic)
        return False

    try:
        message = payload if isinstance(payload, str) else json.dumps(payload)
        result = _client.publish(topic, message, qos=qos)
        # paho returns an MQTTMessageInfo with rc attribute
        rc = getattr(result, "rc", None)
        if rc is not None and rc != mqtt.MQTT_ERR_SUCCESS:
            log.warning("Failed to publish to %s (%s:%s): rc=%s", topic, MQTT_BROKER_HOST, MQTT_BROKER_PORT, rc)
            return False
        log.info("Published to %s (%s:%s) qos=%s", topic, MQTT_BROKER_HOST, MQTT_BROKER_PORT, qos)
        return True
    except Exception as e:
        log.error("Failed to publish to %s (%s:%s): %s", topic, MQTT_BROKER_HOST, MQTT_BROKER_PORT, e)
        return False


def publish_command(device_id: str, command: dict) -> bool:
    """Publish a blocking command to an ESP32 device over MQTT."""
    topic = f"iot/commands/{device_id}"
    return publish_to_topic(topic, command, qos=1)

def on_subscribe(client, userdata, mid, granted_qos):
    """Called when subscription is acknowledged."""
    log.debug("✅  Subscribed (mid=%d, qos=%s)", mid, granted_qos)


def on_log(client, userdata, level, buf):
    """Optional: log MQTT library messages."""
    # Uncomment to debug MQTT issues
    # log.debug("[MQTT] %s", buf)
    pass


# ═════════════════════════════════════════════════════════════════
# MESSAGE HANDLERS
# ═════════════════════════════════════════════════════════════════

def _handle_flow(client, topic: str, payload: dict):
    """
    Handle network flow data.
    Expected payload schema:
    {
      "timestamp": "2024-01-15T10:30:45.123Z",
      "device_id": "ESP32E-01",
      "duration": 0.5,
      "src_bytes": 1200,
      ...
      "decision": "NORMAL" or "ATTACK",
      "confidence": 0.95,
      "z_score": 0.12
    }
    """
    try:
        device_id = payload.get("device_id") or (topic.rsplit("/", 1)[-1] if topic else "unknown")
        timestamp = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"

        if _is_generated_record(payload):
            _mqtt_log_received(topic, device_id, "FLOW", payload.get("decision", "UNKNOWN"),
                              packets=int(payload.get("src_pkts", 0)) + int(payload.get("dst_pkts", 0)),
                              z_score=float(payload.get("z_score", 0)),
                              csv_path="realtime_esp32.csv",
                              storage_status="IGNORED GENERATED RECORD")
            return

        if "duration" not in payload:
            _mqtt_log_error(topic, "Flow missing 'duration'", "MQTT ERROR")
            return

        _device_status[device_id] = {
            "device_id": device_id,
            "status": "online",
            "mqtt": True,
            "timestamp": timestamp,
        }

        row = {
            "timestamp": timestamp,
            "device_id": device_id,
            "decision": payload.get("decision", "NORMAL"),
            "confidence": payload.get("confidence", 0),
            "z_score": payload.get("z_score", 0),
            "ml_probability": payload.get("ml_probability", 0),
            "duration_s": payload.get("duration", payload.get("duration_s", 0)),
            "src_bytes": payload.get("src_bytes", 0),
            "dst_bytes": payload.get("dst_bytes", 0),
            "src_pkts": payload.get("src_pkts", 0),
            "dst_pkts": payload.get("dst_pkts", 0),
            "packet_rate": payload.get("packet_rate", 0),
            "byte_rate": payload.get("byte_rate", 0),
            "bytes_per_pkt": payload.get("bytes_per_pkt", 0),
            "payload_ratio": payload.get("payload_ratio", 0),
            "proto_tcp": payload.get("proto_tcp", 0),
            "proto_udp": payload.get("proto_udp", 0),
            "proto_icmp": payload.get("proto_icmp", 0),
            "conn_ok": payload.get("conn_ok", 0),
            "conn_s0": payload.get("conn_s0", 0),
            "conn_rej": payload.get("conn_rej", 0),
            "jitter": payload.get("jitter", 0),
            "flow_weight": payload.get("flow_weight", 0),
            "magnitude": payload.get("magnitude", 0),
            "variance": payload.get("variance", 0),
            "logged_in": payload.get("logged_in", 0),
            "num_failed_logins": payload.get("num_failed_logins", 0),
            "srv_count": payload.get("srv_count", 0),
            "mirror_status": payload.get("mirror_status", ""),
            "sandbox_decision": payload.get("sandbox_decision", ""),
            "block_status": payload.get("block_status", ""),
        }

        block_status = ""
        if _scaler is not None and _detector is not None:
            try:
                from utils.feature_extraction import extract_features
                from attack_analyzer import should_block
                from block_manager import get_block_manager

                vec = extract_features(payload)
                vec_sc = _scaler.transform(vec.reshape(1, -1))[0]
                result = _detector.predict_single(vec_sc)

                # Honor edge device attack labels when backend model disagrees.
                edge_decision = str(payload.get("decision", "")).upper()
                if not result.get("is_attack") and edge_decision == "ATTACK":
                    result["is_attack"] = True
                    result["confidence"] = float(payload.get("confidence", result.get("confidence", 0.5)))
                    result["probability"] = float(payload.get("ml_probability", result.get("probability", 0.0)))
                    result["xgb_prob"] = result.get("xgb_prob", 0.0)
                    result["ae_recon_err"] = result.get("ae_recon_err", 0.0)

                alert_payload = json.dumps({
                    "is_attack":  result["is_attack"],
                    "confidence": result["confidence"],
                    "probability": result.get("probability", 0.0),
                    "ae_recon_err": result.get("ae_recon_err", 0.0),
                    "timestamp":    datetime.utcnow().isoformat() + "Z",
                })
                client.publish(f"iot/alerts/{device_id}", alert_payload, qos=1)

                if result.get("is_attack"):
                    decision = should_block(result, payload)
                    if decision and decision.get("should_block"):
                        bm = get_block_manager()
                        cmd = bm.create_command(
                            device_id=device_id,
                            action=decision["action"],
                            target=decision["target"],
                            reason=decision["reason"],
                            attack_data=payload,
                            status="PENDING",
                        )
                        if publish_command(device_id, cmd.to_dict()):
                            bm.mark_sent(cmd.cmd_id)
                            block_status = "SENT"
                        else:
                            block_status = "PENDING"

                row["block_status"] = block_status

                try:
                    from server import emit_socket_event
                    emit_socket_event("network_event", {
                        "device_id": device_id,
                        "topic": topic,
                        "decision": "ATTACK" if result["is_attack"] else "NORMAL",
                        "confidence": result["confidence"],
                        "probability": result.get("probability", 0.0),
                        "ae_recon_err": result.get("ae_recon_err", 0.0),
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                        **{k: row[k] for k in ["packet_rate", "byte_rate", "src_bytes", "dst_bytes"] if k in row}
                    })
                except Exception:
                    pass
            except Exception as e:
                log.warning("ML inference failed for %s: %s", device_id, e)

        success = _append_csv_row(REALTIME_CSV, REALTIME_HEADER, row)
        decision = str(row["decision"]).upper()
        packets = int(row.get("src_pkts", 0)) + int(row.get("dst_pkts", 0))
        z_score = float(row.get("z_score", 0) or 0)
        _mqtt_log_received(topic, device_id, "FLOW", decision, packets, z_score,
                          csv_path="realtime_esp32.csv",
                          storage_status="STORED" if success else "FAILED")
        if not success:
            _mqtt_log_error(topic, "Failed to write flow row", "CSV ERROR")

    except Exception as e:
        log.error("❌  Error handling flow: %s", e)


def _handle_sensor(topic: str, payload: dict):
    """
    Handle sensor data.
    Expected payload schema:
    {
      "timestamp": "2024-01-15T10:30:45.123Z",
      "device_id": "ESP32E-01",
      "temperature": 28.5,
      "humidity": 65.3,
      "heat_index": 30.2,
      "status": "OK" or "ALERT"
    }
    """
    try:
        device_id = payload.get("device_id") or (topic.rsplit("/", 1)[-1] if topic else "unknown")
        timestamp = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"

        if _is_generated_record(payload):
            _mqtt_log_received(topic, device_id, "SENSOR",
                              csv_path="esp32_sensors.csv",
                              storage_status="IGNORED GENERATED RECORD")
            return

        _device_status[device_id] = {
            "device_id": device_id,
            "status": "online",
            "mqtt": True,
            "timestamp": timestamp,
        }

        temperature = payload.get("temperature")
        if temperature is None:
            temperature = payload.get("temp_c")
        if temperature is None and payload.get("temp_f") is not None:
            temperature = round((float(payload["temp_f"]) - 32.0) * 5.0 / 9.0, 1)

        humidity = payload.get("humidity")
        heat_index = payload.get("heat_index") or payload.get("heat_index_c")

        if temperature is None or humidity is None:
            _mqtt_log_error(topic, "Sensor missing temperature or humidity", "MQTT ERROR")
            return

        row = {
            "timestamp": timestamp,
            "device_id": device_id,
            "temperature": temperature,
            "humidity": humidity,
            "heat_index": heat_index,
            "status": payload.get("status", "OK"),
        }

        success = _append_csv_row(SENSOR_CSV, SENSOR_HEADER, row)
        _mqtt_log_received(topic, device_id, "SENSOR", None, None, None,
                          csv_path="esp32_sensors.csv",
                          storage_status="STORED" if success else "FAILED")
        if not success:
            _mqtt_log_error(topic, "Failed to write sensor row", "CSV ERROR")

    except Exception as e:
        log.error("❌  Error handling sensor: %s", e)


def _handle_status(topic: str, payload: dict):
    """
    Handle device status/heartbeat.
    Expected payload schema:
    {
      "device_id": "ESP32E-01",
      "status": "ONLINE",
      "uptime": 123,
      "wifi_rssi": -40,
      "mqtt_connected": true,
      "tinyml_ready": true
    }
    """
    try:
        device_id = payload.get("device_id") or (topic.rsplit("/", 1)[-1] if topic else "unknown")
        status_value = str(payload.get("status") or payload.get("state") or "ONLINE").upper()
        timestamp = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"
        status = {
            "device_id": device_id,
            "timestamp": timestamp,
            "last_seen": datetime.utcnow().timestamp(),
            **payload,
            "mqtt": bool(payload.get("mqtt", payload.get("mqtt_connected", True))),
            "mqtt_connected": bool(payload.get("mqtt_connected", True)),
            "status": status_value,
            "wifi_rssi": payload.get("wifi_rssi"),
            "uptime": payload.get("uptime", 0),
        }
        _device_status[device_id] = status
        _mqtt_log_received(topic, device_id, "STATUS", status_value, None, None,
                          csv_path=None,
                          storage_status="RECEIVED")
    except Exception as e:
        _mqtt_log_error(topic, str(e), "MQTT ERROR")


def _handle_mirror(topic: str, payload: dict):
    device_id = payload.get("device_id") or (topic.rsplit("/", 1)[-1] if topic else "unknown")
    timestamp = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"
    raw_decision = payload.get("decision")
    edge_decision = payload.get("edge_decision")
    decision = None

    if raw_decision is not None:
        decision = str(raw_decision).upper()
    elif isinstance(edge_decision, bool):
        decision = "ATTACK" if edge_decision else "NORMAL"
    elif edge_decision is not None:
        decision = str(edge_decision).upper()

    confidence = payload.get("confidence") or payload.get("edge_confidence")
    z_score = payload.get("z_score")

    _mqtt_log_received(topic, device_id, "MIRROR",
                      decision=decision or "UNKNOWN",
                      packets=None,
                      z_score=float(z_score) if z_score is not None else None,
                      csv_path=None,
                      storage_status="RECEIVED")

    sandbox_record = None
    try:
        from sandbox import ingest_sample as ingest_mirror
        sandbox_record = ingest_mirror(payload)
        log.info("Sandbox ingested mirror from %s → %s", device_id, sandbox_record.get("sandbox_decision"))
    except Exception as e:
        log.debug("Sandbox ingestion failed: %s", e)

    # Persist mirrored samples into the realtime CSV for visibility so
    # mirrored edge samples appear in the same flow timeline as regular flows.
    try:
        # Heuristic: if mirror contains z_score, features or a decision, treat as a flow record
        if isinstance(payload, dict) and ("z_score" in payload or "features" in payload or "decision" in payload):
            success = append_flow(payload)
            _mqtt_log_received(topic, device_id, "MIRROR-STORE",
                              decision=str(payload.get("decision", "UNKNOWN")).upper(),
                              packets=None,
                              z_score=float(payload.get("z_score")) if payload.get("z_score") is not None else None,
                              csv_path="realtime_esp32.csv",
                              storage_status="STORED" if success else "FAILED")
    except Exception as e:
        log.debug("Failed to persist mirrored sample: %s", e)

    try:
        from server import emit_socket_event
        event_payload = {
            "device_id": device_id,
            "timestamp": timestamp,
            "decision": decision or "UNKNOWN",
            "confidence": confidence,
            "z_score": z_score,
            "mirror_status": payload.get("mirror_status"),
            "sandbox_decision": payload.get("sandbox_decision"),
            "sandbox_score": payload.get("sandbox_score"),
            "edge_decision": payload.get("edge_decision"),
            "edge_confidence": payload.get("edge_confidence"),
        }
        if sandbox_record:
            event_payload.update(sandbox_record)
        emit_socket_event("mirrored_sample", event_payload)
    except Exception as e:
        log.debug("Failed to emit mirrored_sample event: %s", e)


def _handle_block(topic: str, payload: dict):
    device_id = payload.get("device_id") or (topic.rsplit("/", 1)[-1] if topic else "unknown")
    _mqtt_log_received(topic, device_id, "BLOCK",
                      decision=str(payload.get("decision", "")),
                      packets=None,
                      z_score=None,
                      csv_path=None,
                      storage_status="RECEIVED")

    cmd_id = payload.get("cmd_id")
    status = str(payload.get("status", "")).upper()
    if cmd_id:
        try:
            from block_manager import get_block_manager
            bm = get_block_manager()
            if status == "EXECUTED":
                duration = float(payload.get("duration_sec", 0) or 0)
                bm.mark_executed(cmd_id, duration)
            elif status == "FAILED":
                bm.mark_failed(cmd_id, payload.get("reason", ""))
        except Exception as e:
            log.debug("Failed to update block command status for %s: %s", cmd_id, e)


# ═════════════════════════════════════════════════════════════════
# PUBLIC API
# ═════════════════════════════════════════════════════════════════

def _run_mqtt_loop():
    global _client, _connected, _shutdown_flag
    if not mqtt_available or _client is None:
        return

    _client.reconnect_delay_set(min_delay=1, max_delay=5)
    _client.loop_start()

    while not _shutdown_flag.is_set():
        if _connected:
            time.sleep(1)
            continue

        log.warning("MQTT broker unavailable or disconnected; retrying in 5s")
        try:
            _client.connect(MQTT_BROKER_HOST, MQTT_BROKER_PORT, keepalive=MQTT_KEEPALIVE)
        except Exception as e:
            log.warning("MQTT connection failed: %s", e)
            for _ in range(5):
                if _shutdown_flag.is_set():
                    break
                time.sleep(1)
            continue

        for _ in range(10):
            if _shutdown_flag.is_set() or _connected:
                break
            time.sleep(0.5)

    log.info("MQTT reconnect loop exiting")


def start(shutdown_event=None):
    """Start the MQTT client in a background thread."""
    global _client, _shutdown_flag

    if not mqtt_available:
        log.warning("MQTT is disabled because paho-mqtt is not installed.")
        return False

    if shutdown_event is not None:
        _shutdown_flag = shutdown_event

    with _client_lock:
        if _client is not None:
            log.warning("⚠️  MQTT client already running")
            return True

        try:
            _client = mqtt.Client(client_id=f"backend-{os.getpid()}")
            _client.on_connect = on_connect
            _client.on_disconnect = on_disconnect
            _client.on_message = on_message
            _client.on_publish = on_publish
            _client.on_subscribe = on_subscribe
            _client.on_log = on_log

            log.info("🔗  Starting MQTT subscriber thread...")
            thread = threading.Thread(
                target=_run_mqtt_loop,
                name="mqtt-subscriber",
                daemon=True
            )
            thread.start()
            log.info("✅  MQTT subscriber started")
            return True

        except Exception as e:
            log.error("❌  Failed to start MQTT client: %s", e)
            _client = None
            return False


def stop():
    """Stop the MQTT client."""
    global _client, _connected, _shutdown_flag

    _shutdown_flag.set()
    with _client_lock:
        if _client is not None:
            log.info("🛑  Stopping MQTT client...")
            _connected = False
            try:
                _client.disconnect()
            except Exception as e:
                log.debug("MQTT disconnect error: %s", e)
            try:
                _client.loop_stop()
            except Exception as e:
                log.debug("MQTT loop stop error: %s", e)
            _client = None


def append_flow(data: dict) -> bool:
    """Append a flow record to the canonical realtime flow CSV."""
    try:
        if not isinstance(data, dict):
            return False
        if _is_generated_record(data):
            return False
        payload = dict(data)
        payload["decision"] = payload.get("decision", "NORMAL")
        payload["timestamp"] = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"
        row = {
            "timestamp": payload["timestamp"],
            "device_id": payload.get("device_id", "unknown"),
            "decision": payload.get("decision", "NORMAL"),
            "confidence": payload.get("confidence", 0),
            "z_score": payload.get("z_score", 0),
            "ml_probability": payload.get("ml_probability", 0),
            "duration_s": payload.get("duration", payload.get("duration_s", 0)),
            "src_bytes": payload.get("src_bytes", 0),
            "dst_bytes": payload.get("dst_bytes", 0),
            "src_pkts": payload.get("src_pkts", 0),
            "dst_pkts": payload.get("dst_pkts", 0),
            "packet_rate": payload.get("packet_rate", 0),
            "byte_rate": payload.get("byte_rate", 0),
            "bytes_per_pkt": payload.get("bytes_per_pkt", 0),
            "payload_ratio": payload.get("payload_ratio", 0),
            "proto_tcp": payload.get("proto_tcp", 0),
            "proto_udp": payload.get("proto_udp", 0),
            "proto_icmp": payload.get("proto_icmp", 0),
            "conn_ok": payload.get("conn_ok", 0),
            "conn_s0": payload.get("conn_s0", 0),
            "conn_rej": payload.get("conn_rej", 0),
            "jitter": payload.get("jitter", 0),
            "flow_weight": payload.get("flow_weight", 0),
            "magnitude": payload.get("magnitude", 0),
            "variance": payload.get("variance", 0),
            "logged_in": payload.get("logged_in", 0),
            "num_failed_logins": payload.get("num_failed_logins", 0),
            "srv_count": payload.get("srv_count", 0),
            "mirror_status": payload.get("mirror_status", ""),
            "sandbox_decision": payload.get("sandbox_decision", ""),
            "block_status": payload.get("block_status", ""),
        }
        return _append_csv_row(REALTIME_CSV, REALTIME_HEADER, row)
    except Exception as e:
        log.error("❌ append_flow failure: %s", e)
        return False


def append_sensor(data: dict) -> bool:
    """Append a sensor record to the canonical sensor CSV."""
    try:
        if not isinstance(data, dict):
            return False
        if _is_generated_record(data):
            return False
        payload = dict(data)
        payload["timestamp"] = payload.get("timestamp") or datetime.utcnow().isoformat() + "Z"
        row = {
            "timestamp": payload["timestamp"],
            "device_id": payload.get("device_id", "unknown"),
            "temperature": payload.get("temperature", 0),
            "humidity": payload.get("humidity", 0),
            "heat_index": payload.get("heat_index", 0),
            "status": payload.get("status", "OK"),
        }
        return _append_csv_row(SENSOR_CSV, SENSOR_HEADER, row)
    except Exception as e:
        log.error("❌ append_sensor failure: %s", e)
        return False


def is_connected() -> bool:
    """Check if MQTT is connected."""
    return _connected


def get_device_status(device_id: str = None) -> dict:
    """Get the latest status for a device, or all devices."""
    if device_id:
        return _device_status.get(device_id, {})
    return _device_status.copy()


if __name__ == "__main__":
    # For testing
    logging.basicConfig(level=logging.INFO)
    start()
    try:
        import time
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop()
