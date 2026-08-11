"""
server.py
=========
Flask application factory and configuration.

Initializes:
  1. Flask app with CORS
  2. SocketIO for real-time updates
  3. API routes
  4. MQTT subscriber
"""

import os
import logging
from flask import Flask, jsonify
from flask_cors import CORS
from flask_socketio import SocketIO

log = logging.getLogger("server")

socketio = None


def create_app():
    """Create and configure the Flask application."""
    global socketio
    app = Flask(__name__)

    # ── Configuration ──────────────────────────────────────────
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "iot-sandbox-secret-2024")
    app.config["JSON_SORT_KEYS"] = False

    # ── CORS ───────────────────────────────────────────────────
    CORS(app, resources={
        r"/api/*": {
            "origins": [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:3000",
                "http://127.0.0.1:3000",
                "*"  # Allow all origins (for development)
            ],
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
        }
    })

    # ── SocketIO (for real-time updates) ───────────────────────
    socketio = SocketIO(
        app,
        cors_allowed_origins="*",
        async_mode="threading",
        logger=False,
        engineio_logger=False,
    )

    # ── Register blueprints ────────────────────────────────────
    try:
        from routes import api_bp
        app.register_blueprint(api_bp, url_prefix="/api")
        log.info("✅  Registered API blueprint")
    except ImportError as e:
        log.error("❌  Failed to import routes: %s", e)
        raise

    # ── SocketIO events (optional) ─────────────────────────────
    @socketio.on("connect")
    def on_connect():
        log.info("📱 Client connected: %s", socketio.server.environ.get("REMOTE_ADDR"))
        socketio.emit("server_response", {"data": "Connected to server"})

    @socketio.on("disconnect")
    def on_disconnect():
        log.info("📱 Client disconnected")

    @app.route("/", methods=["GET"])
    def root():
        return jsonify({
            "service": "IoT Sandbox Backend",
            "version": "1.0",
            "message": "Use /api/ for backend endpoints",
        }), 200

    return app, socketio


def emit_socket_event(event: str, data: dict, namespace=None, broadcast=True) -> bool:
    """Emit a Socket.IO event if the server is initialized."""
    if socketio is None:
        log.debug("Socket.IO server not initialized, skipping emit: %s", event)
        return False
    try:
        socketio.emit(event, data, namespace=namespace, broadcast=broadcast)
        return True
    except Exception as e:
        log.debug("Failed to emit Socket.IO event %s: %s", event, e)
        return False


def stop_server() -> bool:
    """Stop the SocketIO server if it is running."""
    if socketio is None:
        return False
    try:
        socketio.stop()
        log.info("✅ Socket.IO server stop requested")
        return True
    except Exception as e:
        log.debug("Could not stop Socket.IO server cleanly: %s", e)
        return False


if __name__ == "__main__":
    # For testing only
    logging.basicConfig(level=logging.INFO)
    app, socketio = create_app()
    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        debug=False,
        allow_unsafe_werkzeug=True,
    )
