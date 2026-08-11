#ifndef CONFIG_H
#define CONFIG_H

// ==========================
// WiFi Configuration
// ==========================
#define WIFI_SSID        "SUGUMARKRISHNAN_8826"
#define WIFI_PASSWORD    "12345678"

// ==========================
// Backend Configuration
// ==========================
#define BACKEND_HOST     "192.168.137.1"
#define BACKEND_PORT     5000
#define PREDICT_PATH     "/api/mirror"

// ==========================
// MQTT Configuration
// ==========================
#define MQTT_BROKER_HOST "192.168.137.1"
#define MQTT_BROKER_PORT 1883
#define MQTT_USERNAME    ""
#define MQTT_PASSWORD    ""

// ==========================
// Device Configuration
// ==========================
#define DEVICE_ID        "ESP32E-01"

// ==========================
// GPIO Pins
// ==========================
#define LED_STATUS       2
#define LED_ALERT        4
#define BTN_TEST         0
#define BTN_CLEAR_CACHE  35
#define DHT_PIN          15
#define DHT_TYPE         DHT22

// ==========================
// Timing
// ==========================
#define SAMPLE_MS            500UL
#define FLOW_RESET_MS        5000UL
#define HEARTBEAT_MS         30000UL
#define SENSOR_INTERVAL_MS   30000UL

// ==========================
// Detection
// ==========================
#define Z_THRESHOLD          2.5f
#define Z_THRESHOLD_HARD      3.5f
#define WINDOW_SIZE          30
#define ML_THRESHOLD          0.80f

// FIX: was 10. Your device's actual idle traffic floor (own MQTT
// pings, sensor publishes, command polling) only produces 0-2 packets
// per 5s window under normal conditions — 10 was unreachable and
// silently blocked ALL evaluation (0 evaluated flows over 3+ minutes
// in your last log). Lowered to 2: this still filters out true
// zero-packet noise, while a real flood/scan aimed at this device
// will spike well past this within one sample tick, so real attacks
// are still caught easily. Raise this back up later only if you add
// workloads that make this device's own baseline traffic heavier.
#define MIN_FLOW_PACKETS      2

// ==========================
// Mirroring
// ==========================
#define MIRROR_THRESHOLD      2.5f
#define MIRROR_SAMPLE_PERCENT 1
#define MIRROR_MAX_BYTES      64

// ==========================
// Cache
// ==========================
#define CACHE_MAX_SIZE    50
#define CACHE_SIM_THRESH  0.95f

// ==========================
// Communication
// ==========================
#define USE_MQTT          true
#define USE_HTTP_FB       true

// ==========================
// Debug
// ==========================
#define DEBUG_PRINT_FEATURES  0

#endif // CONFIG_H