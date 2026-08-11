#include <Arduino.h>
#include "config.h"
#include "packet_monitor.h"
#include "wifi_setup.h"
#include "sensor_reader.h"
#include "mqtt_client.h"
#include "pattern_cache.h"
#include "tinyml_inference.h"
#include "edge_mirror.h"
#include "block_command.h"

// ────────── Forward declarations ──────────
void _blinkAlert(int times);
void _printHeartbeat(unsigned long now);
void _printFeatures(const float feat[NN_INPUT_SIZE]);

// ────────── External globals ──────────
extern PersistentPatternCache patternCache;
extern WiFiClient wifiClient;
extern PubSubClient mqttClient;
extern SensorReading latestReading;
extern unsigned long lastSensorRead;

// ────────── Objects ──────────
FlowMonitor monitor;
EdgeInference edgeAI;
EdgeMirror mirror;

// ────────── Timing ──────────
unsigned long lastSample    = 0;
unsigned long lastReset     = 0;
unsigned long lastHeartbeat = 0;

// ────────── Counters ──────────
unsigned long totalFlows            = 0;   // windows that had enough packets to evaluate
unsigned long totalLowTrafficSamples = 0;   // low-volume windows that are still evaluated
unsigned long totalAttacks          = 0;
unsigned long totalNormal           = 0;
unsigned long totalBlocked          = 0;
unsigned long tinymlSkipped         = 0;
unsigned long inferenceCount        = 0;

// ────────── Blocking state ──────────
char lastMqttCommandMsg[512] = {0};

bool snifferOk = false;

// =====================================================
void setup() {
    Serial.begin(115200);
    delay(1000);

    pinMode(LED_STATUS, OUTPUT);
    pinMode(LED_ALERT,  OUTPUT);
    pinMode(BTN_TEST,   INPUT_PULLUP);

    Serial.println("\n=== ESP32 Edge AI IDS ===");

    for (int i = 0; i < 3; i++) {
        digitalWrite(LED_STATUS, HIGH);
        digitalWrite(LED_ALERT,  HIGH);
        delay(150);
        digitalWrite(LED_STATUS, LOW);
        digitalWrite(LED_ALERT,  LOW);
        delay(150);
    }

    sensorBegin();
    patternCache.begin();
    patternCache.clear();
    connectWiFi();

    if (!wifiConnected) {
        while (true) {
            digitalWrite(LED_ALERT, HIGH); delay(300);
            digitalWrite(LED_ALERT, LOW);  delay(300);
        }
    }

    Serial.println(WiFi.localIP());
    snifferOk = startSniffer();

    if (USE_MQTT) {
        setupMQTT();
        mqttConnect();
    }

    if (!edgeAI.begin()) {
        Serial.println("[WARN] TinyML failed");
    } else {
        edgeAI.diagnostics();
    }

    lastSensorRead = millis() - SENSOR_INTERVAL_MS;
    sensorTick();

    monitor.reset();
    lastSample    = millis();
    lastReset     = millis();
    lastHeartbeat = millis();

    digitalWrite(LED_STATUS, HIGH);
}

// =====================================================
void loop() {
    unsigned long now = millis();

    maintainWiFi();
    if (USE_MQTT) maintainMQTT();

    // ────────── Process blocking commands ──────────
    if (newCommand) {
        newCommand = false;
        BlockCommand cmd = {};
        if (parseBlockCommand(lastCommandMsg, cmd)) {
            executeBlockCommand(cmd);
        }
    }

    if (wifiConnected && !snifferOk) {
        snifferOk = startSniffer();
        monitor.reset();
        lastReset = now;
    }

    if (now - lastHeartbeat >= HEARTBEAT_MS) {
        lastHeartbeat = now;
        _printHeartbeat(now);
    }

    // ────────── Sensor ──────────
    bool freshSensor = sensorTick();
    if (freshSensor && latestReading.valid) {
        if (USE_MQTT && mqttClient.connected()) {
            sensorPublishMQTT(mqttClient);
        }
    }

    // ────────── Reset window ──────────
    // The ONLY place the flow window resets during normal operation.
    // It accumulates for the full FLOW_RESET_MS period, giving stable
    // rate statistics instead of noisy sub-second snapshots.
    if (now - lastReset >= FLOW_RESET_MS) {
        monitor.reset();
        lastReset = now;
    }

    // ────────── Sampling tick ──────────
    if (now - lastSample < SAMPLE_MS) return;
    lastSample = now;

    FlowFeatures f = monitor.extract();
    uint32_t pktsSoFar = (uint32_t)(f.src_pkts + f.dst_pkts);

    bool lowTraffic = pktsSoFar < MIN_FLOW_PACKETS;
    if (lowTraffic) {
        totalLowTrafficSamples++;
        Serial.printf("[FLOW] low traffic: %lu packets (need %d) — ignored (continuing for mirroring)\n",
                      (unsigned long)pktsSoFar, MIN_FLOW_PACKETS);
        // Note: do NOT return here so mirroring and further processing
        // can run on smaller samples. This allows mirror.mirror(...) to
        // send low-packet windows to the sandbox for deeper analysis.
    }

    totalFlows++;
    float z = monitor.anomalyScore(f);

    Serial.printf("[FLOW] packets=%lu duration=%.2fs z=%.3f\n",
                  (unsigned long)pktsSoFar, f.duration, z);

    // ────────── Inference ──────────
    EdgeResult result;
    result.is_attack   = false;
    result.confidence  = 0.0f;
    result.probability = 0.0f;
    result.valid        = false;

    bool zAttack  = (z >= Z_THRESHOLD);
    bool mlAttack = false;

    if (edgeAI.isReady()) {
        result = edgeAI.predict(f);
        inferenceCount++;

#if DEBUG_PRINT_FEATURES
        float feat[NN_INPUT_SIZE];
        flowToArray(f, feat);
        _printFeatures(feat);
#endif

        mlAttack = (result.probability >= ML_THRESHOLD);

        // ────────── Combined decision (Z AND ML must agree) ──────────
        // Fixes the false-positive pattern where the NN alone (e.g.
        // prob=0.98) fired an attack on completely ordinary traffic
        // (z=0.65). Now the NN's opinion only counts as an attack
        // signal when the rolling z-score also thinks this window is
        // unusual. A hard z ceiling still catches extreme spikes even
        // if the NN is unsure.
        if (zAttack && mlAttack) {
            result.is_attack  = true;
            result.confidence = result.probability;
        } else if (z >= Z_THRESHOLD_HARD) {
            result.is_attack  = true;
            result.confidence = min(z / 5.0f, 1.0f);
        } else {
            result.is_attack  = false;
            // Keep reporting the NN's raw probability for visibility
            // even when it didn't win the decision — but confidence
            // reflects the actual (non-attack) decision, not a stale
            // number from a different code path.
            result.confidence = result.probability;
        }
    } else {
        // NN not ready — z-score only, hard threshold
        result.is_attack   = (z >= Z_THRESHOLD_HARD);
        result.confidence  = min(z / 5.0f, 1.0f);
        result.probability = 0.0f;  // no ML opinion exists — not "0% attack", just absent
        result.valid        = true;
        Serial.println("[INFER] NN not ready — z-score only");
    }

    Serial.printf("[ML] prob=%.2f  [DECISION] %s  conf=%.2f\n",
                  result.probability,
                  result.is_attack ? "ATTACK" : "NORMAL",
                  result.confidence);

    // Previously blocked repeated patterns at edge; now disabled.
    if (result.is_attack && patternCache.should_block(f, z)) {
        Serial.println("[CACHE] Pattern matched (edge block disabled) — forwarding to backend");
    }

    // ────────── Mirror ──────────
    MirrorResult mr = mirror.mirror(f, result, z);

    if (result.is_attack) {
        totalAttacks++;
        _blinkAlert(2);

        Serial.printf("[ATTACK] mirrored=%s\n", mr.sent ? "YES" : "NO");

        if (mr.sent && result.probability >= 0.5f) {
            patternCache.add_attack(f, result.confidence, "EdgeAI");
            Serial.println("[CACHE] Stored — NN confirmed");
        } else {
            Serial.printf("[CACHE] Skipped — prob=%.2f z=%.2f\n",
                          result.probability, z);
        }
    } else {
        totalNormal++;
    }

    // monitor.reset() intentionally NOT called here — the window is
    // only reset by the FLOW_RESET_MS timer above.
}

// =====================================================
void _blinkAlert(int times) {
    for (int i = 0; i < times; i++) {
        digitalWrite(LED_ALERT, HIGH); delay(40);
        digitalWrite(LED_ALERT, LOW);  delay(40);
    }
}

// =====================================================
void _printFeatures(const float feat[NN_INPUT_SIZE]) {
    Serial.println("[FEATURES]");
    for (int i = 0; i < NN_INPUT_SIZE; i++) {
        Serial.printf("  f[%02d] = %.6f\n", i, feat[i]);
    }
}

// =====================================================
void _printHeartbeat(unsigned long now) {
    Serial.println("\n========= DEVICE STATUS =========");
    Serial.printf("Uptime: %lu sec\n",      now / 1000);
    Serial.printf("Evaluated flows: %lu\n", totalFlows);
    Serial.printf("Low traffic samples: %lu\n", totalLowTrafficSamples);
    Serial.printf("Attacks: %lu\n",         totalAttacks);
    Serial.printf("Normal: %lu\n",          totalNormal);
    Serial.printf("Blocked: %lu\n",         totalBlocked);
    Serial.printf("TinyML runs: %lu\n",     inferenceCount);
    Serial.printf("WiFi RSSI: %d\n",        WiFi.RSSI());
    Serial.printf("Heap: %u\n",             ESP.getFreeHeap());
    uint32_t total, txp, rxp, ignored, malformed, mgmt, data, third, tcp, udp, icmp, txb, rxb;
    portENTER_CRITICAL(&snifferMux);
    total     = g_total_pkts;
    txp       = g_tx_pkts;
    rxp       = g_rx_pkts;
    ignored   = g_ignored_pkts;
    malformed = g_malformed_pkts;
    mgmt      = g_mgmt;
    data      = g_data;
    third     = g_thirdparty_pkts;
    tcp       = g_tcp_pkts;
    udp       = g_udp_pkts;
    icmp      = g_icmp_pkts;
    txb       = g_tx_bytes;
    rxb       = g_rx_bytes;
    portEXIT_CRITICAL(&snifferMux);
    Serial.printf("[CAPTURE] total=%u tx=%u rx=%u ignored=%u malformed=%u mgmt=%u data=%u thirdparty=%u tcp=%u udp=%u icmp=%u bytes_tx=%u bytes_rx=%u\n",
                  total, txp, rxp, ignored, malformed, mgmt, data, third, tcp, udp, icmp, txb, rxb);
    Serial.printf("MQTT: %s\n",
        (USE_MQTT && mqttClient.connected()) ? "YES" : "NO");
    Serial.printf("TinyML ready: %s\n",
        edgeAI.isReady() ? "YES" : "NO");

    // Blocking statistics
    Serial.printf("\n--- Blocking Status ---\n");
    Serial.printf("Active blocks: %d\n",     blockCount);
    Serial.printf("Packets dropped: %lu\n", blockStats.packetsDropped);
    Serial.printf("Commands received: %lu\n", blockStats.commandsReceived);
    Serial.printf("Commands failed: %lu\n",  blockStats.commandsFailed);

    mirror.printStats();
    printBlockList();
    Serial.println("=================================\n");
}