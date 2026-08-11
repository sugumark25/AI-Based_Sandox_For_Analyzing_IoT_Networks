"""
IoT Sandbox Attack Generator
----------------------------

Generates synthetic attack-flow messages and publishes them
to the MQTT broker for backend testing.

Supported attacks:
    tcp_flood
    udp_flood
    icmp_flood
    burst

Examples:

TCP:
    python attack_generator.py --attack tcp_flood --broker 192.168.137.1 --device ESP32E-01 --rate 5 --count 100 --confirm

UDP:
    python attack_generator.py --attack udp_flood --broker 192.168.137.1 --device ESP32E-01 --rate 5 --count 100 --confirm

ICMP:
    python attack_generator.py --attack icmp_flood --broker 192.168.137.1 --device ESP32E-01 --rate 5 --count 100 --confirm

Burst:
    python attack_generator.py --attack burst --broker 192.168.137.1 --device ESP32E-01 --rate 10 --count 100 --confirm
"""

import argparse
import json
import logging
import sys
import time

try:
    import paho.mqtt.client as mqtt
except ImportError:
    mqtt = None

try:
    import requests
except ImportError:
    requests = None


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

log = logging.getLogger("attack_generator")


# ============================================================
# ATTACK PAYLOAD GENERATORS
# ============================================================

def make_tcp_flood_payload(device_id, seq):
    """
    Synthetic TCP high-rate attack.
    """

    timestamp = int(time.time() * 1000)

    pkt_count = 150 + (seq % 50)
    pkt_size = 1200 + (seq % 300)

    packet_rate = pkt_count * 20
    byte_rate = packet_rate * pkt_size

    return {
        "device_id": device_id,
        "timestamp": timestamp,

        "duration": 0.05,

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
        "conn_s0": 1,
        "conn_rej": 0,

        "jitter": 0,
        "flow_weight": 1.0,
        "magnitude": float(packet_rate),
        "variance": 2000.0,

        "logged_in": 0,
        "num_failed_logins": 0,
        "srv_count": 100,

        "decision": "ATTACK",
        "confidence": 0.96,
        "ml_probability": 0.98,
        "z_score": 5.5,

        "features": [
            float(packet_rate),
            float(byte_rate),
            float(pkt_size)
        ]
    }


def make_udp_flood_payload(device_id, seq):
    """
    Synthetic UDP high-rate attack.
    """

    timestamp = int(time.time() * 1000)

    pkt_count = 250 + (seq % 100)
    pkt_size = 700 + (seq % 300)

    packet_rate = pkt_count * 25
    byte_rate = packet_rate * pkt_size

    return {
        "device_id": device_id,
        "timestamp": timestamp,

        "duration": 0.04,

        "src_bytes": pkt_count * pkt_size,
        "dst_bytes": 0,

        "src_pkts": pkt_count,
        "dst_pkts": 0,

        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "bytes_per_pkt": pkt_size,
        "payload_ratio": 0.0,

        "proto_tcp": 0,
        "proto_udp": 1,
        "proto_icmp": 0,

        "conn_ok": 0,
        "conn_s0": 1,
        "conn_rej": 0,

        "jitter": 0,
        "flow_weight": 1.0,
        "magnitude": float(packet_rate),
        "variance": 3000.0,

        "logged_in": 0,
        "num_failed_logins": 0,
        "srv_count": 150,

        "decision": "ATTACK",
        "confidence": 0.97,
        "ml_probability": 0.99,
        "z_score": 6.0,

        "features": [
            float(packet_rate),
            float(byte_rate),
            float(pkt_size)
        ]
    }


def make_icmp_flood_payload(device_id, seq):
    """
    Synthetic ICMP high-rate attack.
    """

    timestamp = int(time.time() * 1000)

    pkt_count = 300 + (seq % 100)
    pkt_size = 500 + (seq % 200)

    packet_rate = pkt_count * 30
    byte_rate = packet_rate * pkt_size

    return {
        "device_id": device_id,
        "timestamp": timestamp,

        "duration": 0.03,

        "src_bytes": pkt_count * pkt_size,
        "dst_bytes": 0,

        "src_pkts": pkt_count,
        "dst_pkts": 0,

        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "bytes_per_pkt": pkt_size,
        "payload_ratio": 0.0,

        "proto_tcp": 0,
        "proto_udp": 0,
        "proto_icmp": 1,

        "conn_ok": 0,
        "conn_s0": 1,
        "conn_rej": 0,

        "jitter": 0,
        "flow_weight": 1.0,
        "magnitude": float(packet_rate),
        "variance": 4000.0,

        "logged_in": 0,
        "num_failed_logins": 0,
        "srv_count": 200,

        "decision": "ATTACK",
        "confidence": 0.98,
        "ml_probability": 0.995,
        "z_score": 6.5,

        "features": [
            float(packet_rate),
            float(byte_rate),
            float(pkt_size)
        ]
    }


def make_burst_payload(device_id, seq):
    """
    Synthetic burst-style attack.

    Alternates between very high and extreme traffic values.
    """

    timestamp = int(time.time() * 1000)

    if seq % 2 == 0:
        pkt_count = 500
        pkt_size = 1400
    else:
        pkt_count = 900
        pkt_size = 1500

    packet_rate = pkt_count * 40
    byte_rate = packet_rate * pkt_size

    return {
        "device_id": device_id,
        "timestamp": timestamp,

        "duration": 0.02,

        "src_bytes": pkt_count * pkt_size,
        "dst_bytes": 0,

        "src_pkts": pkt_count,
        "dst_pkts": 0,

        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "bytes_per_pkt": pkt_size,
        "payload_ratio": 0.0,

        "proto_tcp": 1,
        "proto_udp": 1,
        "proto_icmp": 0,

        "conn_ok": 0,
        "conn_s0": 1,
        "conn_rej": 1,

        "jitter": 500.0,
        "flow_weight": 2.0,
        "magnitude": float(packet_rate),
        "variance": 10000.0,

        "logged_in": 0,
        "num_failed_logins": 5,
        "srv_count": 300,

        "decision": "ATTACK",
        "confidence": 0.99,
        "ml_probability": 0.999,
        "z_score": 8.0,

        "features": [
            float(packet_rate),
            float(byte_rate),
            float(pkt_size)
        ]
    }


# ============================================================
# SELECT ATTACK TYPE
# ============================================================

def make_payload(device_id, seq, attack_type):

    if attack_type == "tcp_flood":
        return make_tcp_flood_payload(
            device_id,
            seq
        )

    if attack_type == "udp_flood":
        return make_udp_flood_payload(
            device_id,
            seq
        )

    if attack_type == "icmp_flood":
        return make_icmp_flood_payload(
            device_id,
            seq
        )

    if attack_type == "burst":
        return make_burst_payload(
            device_id,
            seq
        )

    raise ValueError(
        f"Unknown attack type: {attack_type}"
    )


# ============================================================
# MQTT PUBLISH
# ============================================================

def publish_attacks(
    broker,
    port,
    topic_base,
    device_id,
    rate,
    count,
    attack_type
):

    if mqtt is None:

        log.error(
            "paho-mqtt is not installed."
        )

        log.error(
            "Run: pip install paho-mqtt"
        )

        return False

    client_id = (
        f"attackgen-{int(time.time())}"
    )

    client = mqtt.Client(
        client_id=client_id
    )

    try:

        log.info(
            "Connecting to MQTT broker %s:%s",
            broker,
            port
        )

        client.connect(
            broker,
            port,
            keepalive=60
        )

    except Exception as e:

        log.error(
            "MQTT connection failed: %s",
            e
        )

        return False

    client.loop_start()

    topic = (
        f"iot/{topic_base}/{device_id}"
    )

    interval = (
        1.0 / max(rate, 1.0)
    )

    sent = 0

    try:

        for i in range(count):

            payload = make_payload(
                device_id,
                i,
                attack_type
            )

            message = json.dumps(
                payload
            )

            result = client.publish(
                topic,
                message,
                qos=1
            )

            if result.rc != mqtt.MQTT_ERR_SUCCESS:

                log.error(
                    "MQTT publish failed: rc=%s",
                    result.rc
                )

                continue

            sent += 1

            log.info(
                "Published %s attack msg %d/%d to %s",
                attack_type,
                sent,
                count,
                topic
            )

            time.sleep(interval)

    except KeyboardInterrupt:

        log.warning(
            "Attack generation interrupted"
        )

    finally:

        client.loop_stop()

        try:
            client.disconnect()
        except Exception:
            pass

    log.info(
        "Finished publishing %d/%d messages",
        sent,
        count
    )

    return sent == count


# ============================================================
# BACKEND COMMAND POLLING
# ============================================================

def poll_and_confirm(
    backend_base,
    device_id,
    confirm=True,
    poll_interval=2.0,
    timeout=30.0
):

    if requests is None:

        log.error(
            "requests is not installed."
        )

        log.error(
            "Run: pip install requests"
        )

        return False

    pending_url = (
        f"{backend_base.rstrip('/')}"
        f"/api/commands/pending/{device_id}"
    )

    deadline = (
        time.time() + timeout
    )

    log.info(
        "Polling backend for pending commands..."
    )

    while time.time() < deadline:

        try:

            response = requests.get(
                pending_url,
                timeout=5
            )

            if response.status_code != 200:

                log.warning(
                    "Backend returned HTTP %s",
                    response.status_code
                )

                time.sleep(
                    poll_interval
                )

                continue

            data = response.json() or {}

            commands = data.get(
                "commands",
                []
            )

            if commands:

                log.info(
                    "Found %d pending command(s) for %s",
                    len(commands),
                    device_id
                )

                for command in commands:

                    cmd_id = command.get(
                        "cmd_id"
                    )

                    action = command.get(
                        "action"
                    )

                    target = command.get(
                        "target"
                    )

                    status = command.get(
                        "status"
                    )

                    log.info(
                        "Command: %s action=%s target=%s status=%s",
                        cmd_id,
                        action,
                        target,
                        status
                    )

                    if confirm and cmd_id:

                        confirm_url = (
                            f"{backend_base.rstrip('/')}"
                            f"/api/commands/{cmd_id}/confirm"
                        )

                        confirm_payload = {
                            "status": "EXECUTED",
                            "duration_sec": 0.5
                        }

                        try:

                            confirm_response = requests.post(
                                confirm_url,
                                json=confirm_payload,
                                timeout=5
                            )

                            log.info(
                                "Confirm POST %s -> HTTP %s",
                                confirm_url,
                                confirm_response.status_code
                            )

                            if confirm_response.status_code == 200:

                                log.info(
                                    "Command %s confirmed successfully",
                                    cmd_id
                                )

                            else:

                                log.warning(
                                    "Command confirmation failed"
                                )

                        except requests.RequestException as e:

                            log.error(
                                "Confirmation request failed: %s",
                                e
                            )

                return True

        except requests.RequestException as e:

            log.warning(
                "Backend request failed: %s",
                e
            )

        except ValueError as e:

            log.error(
                "Invalid JSON response: %s",
                e
            )

        except Exception as e:

            log.error(
                "Unexpected polling error: %s",
                e
            )

        time.sleep(
            poll_interval
        )

    log.warning(
        "No pending commands found within %.1f seconds",
        timeout
    )

    return False


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Synthetic IoT Sandbox attack generator"
        )
    )

    parser.add_argument(
        "--broker",
        default="localhost",
        help="MQTT broker host"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=1883,
        help="MQTT broker port"
    )

    parser.add_argument(
        "--device",
        default="ESP32E-01",
        help="Target ESP32 device ID"
    )

    parser.add_argument(
        "--topic",
        choices=["flows", "mirror"],
        default="flows",
        help="MQTT topic base"
    )

    parser.add_argument(
        "--attack",
        choices=[
            "tcp_flood",
            "udp_flood",
            "icmp_flood",
            "burst"
        ],
        default="udp_flood",
        help="Synthetic attack type"
    )

    parser.add_argument(
        "--rate",
        type=float,
        default=5.0,
        help="Messages per second"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Number of messages"
    )

    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Poll backend and confirm commands"
    )

    parser.add_argument(
        "--backend",
        default="http://127.0.0.1:5000",
        help="Backend HTTP base URL"
    )

    args = parser.parse_args()

    # --------------------------------------------------------
    # Configuration
    # --------------------------------------------------------

    log.info("=" * 70)
    log.info("IoT SANDBOX ATTACK GENERATOR")
    log.info("=" * 70)

    log.info(
        "Attack : %s",
        args.attack
    )

    log.info(
        "Broker : %s:%s",
        args.broker,
        args.port
    )

    log.info(
        "Device : %s",
        args.device
    )

    log.info(
        "Topic  : iot/%s/%s",
        args.topic,
        args.device
    )

    log.info(
        "Rate   : %.1f messages/sec",
        args.rate
    )

    log.info(
        "Count  : %d",
        args.count
    )

    log.info(
        "Backend: %s",
        args.backend
    )

    log.info("=" * 70)

    # --------------------------------------------------------
    # STEP 1
    # --------------------------------------------------------

    success = publish_attacks(
        broker=args.broker,
        port=args.port,
        topic_base=args.topic,
        device_id=args.device,
        rate=args.rate,
        count=args.count,
        attack_type=args.attack
    )

    if not success:

        log.error(
            "Attack publishing failed."
        )

        sys.exit(1)

    # --------------------------------------------------------
    # STEP 2
    # --------------------------------------------------------

    if args.confirm:

        log.info(
            "Waiting for backend processing..."
        )

        time.sleep(1)

        poll_and_confirm(
            backend_base=args.backend,
            device_id=args.device,
            confirm=True
        )

    log.info("=" * 70)
    log.info("ATTACK TEST COMPLETED")
    log.info("=" * 70)


if __name__ == "__main__":
    main()