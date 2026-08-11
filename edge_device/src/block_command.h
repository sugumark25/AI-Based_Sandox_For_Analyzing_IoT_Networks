#pragma once
/*
  block_command.h — Handle blocking commands from backend

  Receives blocking commands via MQTT topic:
    iot/commands/{device_id}

  Executes blocking logic based on command action:
    - block_ip
    - block_proto
    - block_port
    - drop_traffic
*/

#include <Arduino.h>
#include <ArduinoJson.h>
#include "config.h"
#include "packet_monitor.h"

// ------------------------------------------------------------
// Command structure
// ------------------------------------------------------------
struct BlockCommand {
    char cmd_id[64];
    char action[32];
    char target[64];
    char reason[128];
    unsigned long created_at;
    bool valid;
};

// ------------------------------------------------------------
// Block list
// ------------------------------------------------------------
#define MAX_BLOCKS 10

struct BlockEntry {
    char type[16];
    char value[64];
    bool active;
    unsigned long created_at;
};

static BlockEntry blockList[MAX_BLOCKS];
static int blockCount = 0;

// ------------------------------------------------------------
// Statistics
// ------------------------------------------------------------
struct BlockStats {
    unsigned long packetsDropped = 0;
    unsigned long blocksApplied = 0;
    unsigned long commandsReceived = 0;
    unsigned long commandsFailed = 0;
};

static BlockStats blockStats;

// ------------------------------------------------------------
// Check whether packet should be dropped
// ------------------------------------------------------------
inline bool shouldDropPacket(
    const uint8_t* ip_src,
    const uint8_t* ip_dst,
    uint16_t port_src,
    uint16_t port_dst,
    uint8_t proto)
{
    (void)ip_dst;
    (void)port_src;

    for (int i = 0; i < blockCount; i++) {

        if (!blockList[i].active)
            continue;

        if (strcmp(blockList[i].type, "ip") == 0) {

            char ip[20];

            sprintf(
                ip,
                "%u.%u.%u.%u",
                ip_src[0],
                ip_src[1],
                ip_src[2],
                ip_src[3]);

            if (strcmp(ip, blockList[i].value) == 0) {
                blockStats.packetsDropped++;
                return true;
            }
        }

        if (strcmp(blockList[i].type, "proto") == 0) {

            if ((strcmp(blockList[i].value, "ICMP") == 0 && proto == 1) ||
                (strcmp(blockList[i].value, "TCP") == 0 && proto == 6) ||
                (strcmp(blockList[i].value, "UDP") == 0 && proto == 17)) {

                blockStats.packetsDropped++;
                return true;
            }
        }

        if (strcmp(blockList[i].type, "port") == 0) {

            uint16_t p = atoi(blockList[i].value);

            if (port_dst == p) {

                blockStats.packetsDropped++;
                return true;
            }
        }
    }

    return false;
}

// ------------------------------------------------------------

inline void addBlockEntry(const char* type, const char* value)
{
    if (blockCount >= MAX_BLOCKS) {

        Serial.println("[BLOCK] Block list full");
        return;
    }

    strncpy(blockList[blockCount].type,
            type,
            sizeof(blockList[blockCount].type) - 1);

    strncpy(blockList[blockCount].value,
            value,
            sizeof(blockList[blockCount].value) - 1);

    blockList[blockCount].active = true;
    blockList[blockCount].created_at = millis();

    blockCount++;
    blockStats.blocksApplied++;

    Serial.printf(
        "[BLOCK] Added %s : %s\n",
        type,
        value);
}

// ------------------------------------------------------------

inline void clearAllBlocks()
{
    blockCount = 0;

    for (int i = 0; i < MAX_BLOCKS; i++)
        blockList[i].active = false;

    Serial.println("[BLOCK] Cleared");
}

// ------------------------------------------------------------
// Print current block list (used in heartbeat)
// ------------------------------------------------------------

inline void printBlockList()
{
    Serial.printf("[BLOCK] Active entries: %d/%d\n", blockCount, MAX_BLOCKS);

    for (int i = 0; i < blockCount; i++) {

        if (!blockList[i].active)
            continue;

        Serial.printf("  [%d] type=%-6s value=%-16s age=%lus\n",
                      i,
                      blockList[i].type,
                      blockList[i].value,
                      (unsigned long)((millis() - blockList[i].created_at) / 1000UL));
    }
}

// ------------------------------------------------------------

inline void executeBlockCommand(const BlockCommand& cmd)
{
    blockStats.commandsReceived++;

    if (strcmp(cmd.action, "block_ip") == 0)
        addBlockEntry("ip", cmd.target);

    else if (strcmp(cmd.action, "block_port") == 0)
        addBlockEntry("port", cmd.target);

    else if (strcmp(cmd.action, "block_proto") == 0)
        addBlockEntry("proto", cmd.target);

    else if (strcmp(cmd.action, "clear_blocks") == 0)
        clearAllBlocks();

    else {

        blockStats.commandsFailed++;

        Serial.printf(
            "[BLOCK] Unknown command %s\n",
            cmd.action);
    }
}

// ------------------------------------------------------------

inline bool parseBlockCommand(
    const char* json,
    BlockCommand& cmd)
{
    StaticJsonDocument<256> doc;

    auto err = deserializeJson(doc, json);

    if (err) {

        Serial.println("[BLOCK] JSON Parse Failed");
        return false;
    }

    strncpy(cmd.cmd_id,
            doc["cmd_id"] | "",
            sizeof(cmd.cmd_id) - 1);

    strncpy(cmd.action,
            doc["action"] | "",
            sizeof(cmd.action) - 1);

    strncpy(cmd.target,
            doc["target"] | "",
            sizeof(cmd.target) - 1);

    strncpy(cmd.reason,
            doc["reason"] | "",
            sizeof(cmd.reason) - 1);

    cmd.created_at = millis();
    cmd.valid = true;

    return true;
}