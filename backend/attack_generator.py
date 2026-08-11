"""
attack_generator.py
===================
Simple attack generator for testing the IoT Sandbox backend.

Usage examples:
  python attack_generator.py --broker 192.168.137.1 --device ESP32E-01 --rate 5 --count 50 --confirm

Options:
  --broker    MQTT broker host (default: localhost)
  --port      MQTT broker port (default: 1883)
  --device    Target device id (default: ESP32E-01)
  --topic     Topic base (flows|mirror) (default: flows)
  --rate      Messages per second (default: 5)
  --count     Total messages to send (default: 100)
  --confirm   Poll backend for pending commands and POST confirm (default: False)
  --backend   Backend HTTP base (default: http://localhost:5000)

This script publishes benign-looking but high-rate attack flow payloads
that the backend will treat as edge-declared attacks and (if configured)
should generate blocking commands which this script can optionally poll
and confirm to exercise the full block lifecycle.
"""

import argparse
import json
import logging
import sys
import time
from datetime import datetime

try:
    import paho.mqtt.client as mqtt
except Exception:
    mqtt = None

try:
    import requests
except Exception:
    requests = None

log = logging.getLogger("attack_generator")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def make_payload(device_id: str, seq: int):
    now = int(time.time() * 1000)
    # Simulate a malicious flow: high packet_rate, high byte_rate
    pkt_count = 100 + (seq % 50)
    pkt_size = 1000 + (seq % 500)
    packet_rate = pkt_count * 10
    byte_rate = packet_rate * pkt_size

    payload = {
        "device_id": device_id,
        "timestamp": now,
        "duration": 0.1,
        "src_bytes": pkt_count * pkt_size,
        "dst_bytes": 0,
        "src_pkts": pkt_count,
        "dst_pkts": 0,
        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "bytes_per_pkt": pkt_size,
        "payload_ratio": 0.0,
        "proto_tcp": 1,
        "proto_udp": 0,
        "proto_icmp": 0,
        "conn_ok": 0,
        "conn_s0": 0,
        "conn_rej": 0,
        "jitter": 0,
        "flow_weight": 1.0,
        "magnitude": float(packet_rate),
        "variance": 1000.0,
        # Edge-declared decision so backend honors it even if model disagrees
        "decision": "ATTACK",
        "confidence": 0.95,
        "ml_probability": 0.98,
        "z_score": 5.0,
        "features": [float(packet_rate), float(byte_rate), float(pkt_size)]
    }
    return payload


def publish_attacks(broker: str, port: int, topic_base: str, device_id: str, rate: float, count: int):
    if mqtt is None:
        log.error("paho-mqtt is not installed. Install with: pip install paho-mqtt")
        return False

    client = mqtt.Client(client_id=f"attackgen-{int(time.time())}")
    try:
        client.connect(broker, port)
    except Exception as e:
        log.error("Failed to connect to MQTT broker %s:%s — %s", broker, port, e)
        return False

    client.loop_start()

    topic = f"iot/{topic_base}/{device_id}"
    interval = 1.0 / max(rate, 1.0)
    sent = 0
    try:
        for i in range(count):
            payload = make_payload(device_id, i)
            client.publish(topic, json.dumps(payload), qos=1)
            sent += 1
            log.info("Published attack msg %d/%d to %s", sent, count, topic)
            time.sleep(interval)
    except KeyboardInterrupt:
        log.info("Interrupted by user")
    finally:
        client.loop_stop()
        try:
            client.disconnect()
        except Exception:
            pass

    log.info("Finished publishing %d messages", sent)
    return True


def poll_and_confirm(backend_base: str, device_id: str, confirm: bool = True, poll_interval: float = 2.0, timeout: float = 30.0):
    if requests is None:
        log.error("requests not installed. Install with: pip install requests")
        return False

    end = time.time() + timeout
    pending_url = f"{backend_base.rstrip('/')}/api/commands/pending/{device_id}"
    try:
        while time.time() < end:
            r = requests.get(pending_url, timeout=5)
            if r.status_code != 200:
                log.debug("Pending request returned %s", r.status_code)
                time.sleep(poll_interval)
                continue

            data = r.json() or {}
            commands = data.get("commands", [])
            if commands:
                log.info("Found %d pending command(s) for %s", len(commands), device_id)
                for cmd in commands:
                    cmd_id = cmd.get("cmd_id")
                    log.info("Command: %s action=%s target=%s status=%s", cmd_id, cmd.get("action"), cmd.get("target"), cmd.get("status"))
                    if confirm and cmd_id:
                        confirm_url = f"{backend_base.rstrip('/')}/api/commands/{cmd_id}/confirm"
                        payload = {"status": "EXECUTED", "duration_sec": 0.5}
                        try:
                            rc = requests.post(confirm_url, json=payload, timeout=5)
                            log.info("Confirm POST %s -> %s", confirm_url, rc.status_code)
                        except Exception as e:
                            log.warning("Failed to POST confirm for %s: %s", cmd_id, e)
                return True

            time.sleep(poll_interval)
    except Exception as e:
        log.error("Error polling backend: %s", e)
        return False

    log.info("No pending commands found within timeout")
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--broker", default="localhost")
    parser.add_argument("--port", type=int, default=1883)
    parser.add_argument("--device", default="ESP32E-01")
    parser.add_argument("--topic", choices=["flows", "mirror"], default="flows")
    parser.add_argument("--rate", type=float, default=5.0)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--confirm", action="store_true")
    parser.add_argument("--backend", default="http://localhost:5000")
    args = parser.parse_args()

    log.info("Starting attack generator: broker=%s:%s device=%s topic=%s rate=%.1f count=%d", args.broker, args.port, args.device, args.topic, args.rate, args.count)

    ok = publish_attacks(args.broker, args.port, args.topic, args.device, args.rate, args.count)
    if not ok:
        log.error("Publishing failed; aborting")
        sys.exit(1)

    # Give backend a moment to process and publish commands
    if args.confirm:
        log.info("Polling backend for pending commands to confirm")
        poll_and_confirm(args.backend, args.device, confirm=True)


if __name__ == "__main__":
    main()
