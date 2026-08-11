"""
attack_flow_verify.py
======================
Utility to verify backend attack ingestion, analysis, and block command creation.

Run this after starting the backend or from the repo root to simulate one attack flow
and inspect the resulting SQLite blocking summary.
"""

import json
import logging
import sys
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mqtt_handler import _handle_flow, _detector, _scaler
from block_manager import get_block_manager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

class DummyClient:
    def publish(self, topic, payload, qos=1):
        logging.info("Publishing MQTT message to %s", topic)
        logging.debug("Payload: %s", payload)
        class Result:
            rc = 0
        return Result()


def create_attack_payload(device_id: str = "ESP32-VERIFY") -> dict:
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "device_id": device_id,
        "duration": 0.5,
        "src_bytes": 200000,
        "dst_bytes": 50000,
        "src_pkts": 10000,
        "dst_pkts": 10,
        "packet_rate": 12000,
        "byte_rate": 300000,
        "bytes_per_pkt": 20,
        "payload_ratio": 0.8,
        "proto_tcp": 1,
        "proto_udp": 0,
        "proto_icmp": 0,
        "conn_ok": 5,
        "conn_s0": 50,
        "conn_rej": 200,
        "jitter": 0.05,
        "flow_weight": 0.7,
        "magnitude": 0.8,
        "variance": 12.0,
        "logged_in": 0,
        "num_failed_logins": 0,
        "srv_count": 8,
        "z_score": 3.2,
        "ml_probability": 0.96,
        "decision": "ATTACK",
        "confidence": 0.98,
    }


def print_summary():
    bm = get_block_manager()
    summary = bm.get_summary()
    logging.info("Block summary: %s", json.dumps(summary, indent=2))
    history = bm.get_block_history(limit=5)
    logging.info("Recent block history (%d records):", len(history))
    for row in history:
        logging.info("  %s", row)


def main():
    logging.info("Starting attack flow verification")
    payload = create_attack_payload()
    logging.info("Simulating attack flow payload for device %s", payload["device_id"])
    if _detector is None or _scaler is None:
        logging.warning("ML detector/scaler not loaded. This verifies only command creation if the backend is configured.")

    client = DummyClient()
    _handle_flow(client, f"iot/flows/{payload['device_id']}", payload)
    print_summary()
    logging.info("Attack verification complete")


if __name__ == "__main__":
    main()
