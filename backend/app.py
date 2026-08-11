"""
app.py
======
Main entry point for the IoT sandbox backend.

Starts:
  1. Flask API server on :5000
  2. Single MQTT subscriber via backend/mqtt_handler.py
  3. Optional simulation (for testing)

Only `backend/mqtt_handler.py` should connect to MQTT for flow/mirror data.

Usage:
    python app.py                  # Normal mode (MQTT + Flask)
    python app.py --simulate       # With simulation
    python app.py --mqtt-only      # MQTT subscriber only
    python app.py --flask-only     # Flask API only
"""

import os
import sys
import time
import signal
import json
import logging
import argparse
import threading
from datetime import datetime
from pathlib import Path

# ── Configure logging ──────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(name)-20s]  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("app")

BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"
METRICS_PATH = MODEL_DIR / "metrics.json"
BACKEND_NAME = "IoT Sandbox Backend"
BACKEND_VERSION = "v1.0"

# ── Global shutdown event ──────────────────────────────────────────
_shutdown_event = threading.Event()
_shutdown_in_progress = False


def _force_exit_after_timeout(timeout: float = 2.0):
    """Force process exit if graceful shutdown does not complete."""
    time.sleep(timeout)
    log.warning("🛑  Shutdown timeout reached, forcing process exit")
    os._exit(0)


def _signal_handler(signum, frame):
    """Handle Ctrl+C gracefully."""
    global _shutdown_in_progress
    if _shutdown_in_progress:
        return

    _shutdown_in_progress = True
    log.info("🛑  Shutdown signal received (Ctrl+C)")
    _shutdown_event.set()
    threading.Thread(target=_force_exit_after_timeout, daemon=True).start()


def _print_startup_banner(port: int):
    log.info("==============================================================")
    log.info("  %s", BACKEND_NAME)
    log.info("==============================================================")
    log.info("  Flask API       : http://0.0.0.0:%d", port)
    try:
        from mqtt_handler import MQTT_BROKER_HOST, MQTT_BROKER_PORT
        log.info("  MQTT broker     : %s:%s", MQTT_BROKER_HOST, MQTT_BROKER_PORT)
    except Exception:
        log.info("  MQTT broker     : <unknown>")
    log.info("  Dataset dir     : %s", BASE_DIR / "dataset")
    log.info("==============================================================")


def _shutdown_services():
    try:
        from mqtt_handler import stop as mqtt_stop
        log.info("🛑  Stopping MQTT subscriber...")
        mqtt_stop()
        log.info("✅  MQTT subscriber stopped")
    except Exception as e:
        log.warning("⚠️  MQTT subscriber shutdown error: %s", e)

    try:
        from server import stop_server
        if stop_server():
            log.info("✅  SocketIO server stop requested")
    except Exception as e:
        log.debug("SocketIO shutdown helper unavailable: %s", e)


def load_model_metrics():
    if not METRICS_PATH.exists():
        log.warning("Model metrics file not found: %s", METRICS_PATH)
        return {}
    try:
        with open(METRICS_PATH, "r", encoding="utf-8") as f:
            metrics = json.load(f)
        log.info("✅ Model metrics loaded from %s", METRICS_PATH)
        return metrics
    except Exception as e:
        log.warning("Failed to load model metrics: %s", e)
        return {}


def _log_model_metrics(metrics: dict):
    if not metrics:
        log.info("No persisted model metrics available.")
        return
    log.info("Model metadata:")
    log.info("  XGBoost accuracy : %.4f", metrics.get("xgb_val_accuracy", metrics.get("accuracy", 0.0)))
    log.info("  AE threshold     : %.6f", metrics.get("ae_threshold", 0.0))
    log.info("  Decision thresh  : %.3f", metrics.get("decision_threshold", 0.5))
    log.info("  Train samples    : %d", metrics.get("train_samples", 0))


# ═════════════════════════════════════════════════════════════════
# FLASK SERVER
# ═════════════════════════════════════════════════════════════════

def start_flask_server(port: int = 5000):
    """Start the Flask API server in the main thread."""
    try:
        from server import create_app
    except ImportError as e:
        log.error("❌  Failed to import Flask app: %s", e)
        return False

    try:
        log.info("🌐  Starting Flask server on port %d...", port)
        app, socketio = create_app()
        socketio.run(
            app,
            host="0.0.0.0",
            port=port,
            debug=False,
            use_reloader=False,
            log_output=False,
            allow_unsafe_werkzeug=True,
        )
        return True
    except Exception as e:
        log.error("❌  Flask error: %s", e)
        return False


# ═════════════════════════════════════════════════════════════════
# MQTT SUBSCRIBER
# ═════════════════════════════════════════════════════════════════

def start_mqtt_subscriber():
    """Start the MQTT subscriber in a background thread."""
    try:
        from mqtt_handler import start as mqtt_start
    except ImportError as e:
        log.error("❌  Failed to import MQTT handler: %s", e)
        return False

    try:
        log.info("📡  Starting MQTT subscriber...")
        mqtt_start(shutdown_event=_shutdown_event)
        log.info("✅  MQTT subscriber started (background thread)")
        return True
    except Exception as e:
        log.error("❌  MQTT error: %s", e)
        return False


# ═════════════════════════════════════════════════════════════════
# SIMULATION (optional, for testing without real ESP32)
# ═════════════════════════════════════════════════════════════════

def start_simulation():
    """Start a simulation loop that generates test data."""
    log.info("🎮  Starting simulation mode...")

    def _sim_loop():
        import random
        import json
        from mqtt_handler import _handle_flow, _handle_sensor

        while not _shutdown_event.is_set():
            try:
                # Simulate a flow
                is_attack = random.random() < 0.15
                flow = {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "device_id": "ESP32-SIM",
                    "duration": random.uniform(0.1, 5.0),
                    "src_bytes": random.randint(100, 100000) if not is_attack else random.randint(100000, 5000000),
                    "dst_bytes": random.randint(100, 50000),
                    "src_pkts": random.randint(1, 1000) if not is_attack else random.randint(1000, 50000),
                    "dst_pkts": random.randint(1, 1000),
                    "packet_rate": random.uniform(1, 100),
                    "byte_rate": random.uniform(100, 10000),
                    "bytes_per_pkt": random.uniform(50, 500),
                    "payload_ratio": random.uniform(0, 1),
                    "proto_tcp": random.choice([0, 1]),
                    "proto_udp": random.choice([0, 1]),
                    "proto_icmp": random.choice([0, 1]),
                    "conn_ok": 1 if not is_attack else 0,
                    "conn_s0": 0 if not is_attack else random.choice([0, 1]),
                    "conn_rej": random.choice([0, 1]),
                    "jitter": random.uniform(0, 1),
                    "flow_weight": random.uniform(0, 1),
                    "magnitude": random.uniform(0, 1),
                    "variance": random.uniform(0, 1),
                    "logged_in": random.choice([0, 1]),
                    "num_failed_logins": random.randint(0, 5) if is_attack else 0,
                    "srv_count": random.randint(1, 100),
                    "z_score": random.uniform(0, 5) if is_attack else random.uniform(0, 2),
                    "ml_probability": random.uniform(0.6, 0.99) if is_attack else random.uniform(0.01, 0.4),
                    "decision": "ATTACK" if is_attack else "NORMAL",
                    "confidence": random.uniform(0.7, 0.99),
                }
                _handle_flow("iot/flows/ESP32-SIM", flow)

                # Simulate sensor reading (less frequently)
                if random.random() < 0.3:
                    sensor = {
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                        "device_id": "ESP32-SIM",
                        "temperature": random.uniform(25, 35),
                        "humidity": random.uniform(40, 80),
                        "heat_index": random.uniform(25, 40),
                        "status": "OK" if random.random() < 0.95 else "ALERT",
                    }
                    _handle_sensor("iot/sensors/ESP32-SIM", sensor)

                time.sleep(2)  # Simulate every 2 seconds
            except Exception as e:
                log.error("❌  Simulation error: %s", e)
                time.sleep(5)

    thread = threading.Thread(
        target=_sim_loop,
        name="simulator",
        daemon=True
    )
    thread.start()
    log.info("✅  Simulation started (background thread)")


# ═════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════

def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="IoT Sandbox Backend")
    parser.add_argument("--simulate", action="store_true", help="Enable simulation mode")
    parser.add_argument("--mqtt-only", action="store_true", help="MQTT subscriber only")
    parser.add_argument("--flask-only", action="store_true", help="Flask API only")
    parser.add_argument("--no-mqtt", action="store_true", help="Skip MQTT subscriber")
    parser.add_argument("--port", type=int, default=5000, help="Flask port (default: 5000)")
    args = parser.parse_args()

    log.info("════════════════════════════════════════════════════════════")
    log.info("IoT Sandbox Backend")
    log.info("════════════════════════════════════════════════════════════")
    log.info("Start time: %s", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    log.info("Python: %s", sys.version.split()[0])
    log.info("Working dir: %s", BASE_DIR)

    # Register signal handlers
    signal.signal(signal.SIGINT, _signal_handler)
    try:
        signal.signal(signal.SIGTERM, _signal_handler)
    except AttributeError:
        # SIGTERM may not be available on Windows
        pass

    # Startup banner
    _print_startup_banner(args.port)
    model_metrics = load_model_metrics()
    _log_model_metrics(model_metrics)

    # ── Phase 1: Start MQTT subscriber ─────────────────────────
    if not args.flask_only:
        if not args.no_mqtt:
            success = start_mqtt_subscriber()
            if not success and not args.mqtt_only:
                log.warning("⚠️  MQTT failed, continuing with Flask API only")

    # ── Phase 2: Start simulation (optional) ────────────────────
    if args.simulate:
        start_simulation()

    # ── Phase 3: Start Flask server (non-blocking) ──────────────
    if not args.mqtt_only:
        started = start_flask_server(port=args.port)
        if not started:
            log.warning("⚠️  Flask failed to start; continuing with background services only")

    # If running simulation or MQTT-only, we've already started those.
    # Now wait until a shutdown signal is received and then shut down services.
    try:
        while not _shutdown_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown_event.set()
    finally:
        _shutdown_services()

    log.info("🛑  Backend shutdown complete")


if __name__ == "__main__":
    main()
