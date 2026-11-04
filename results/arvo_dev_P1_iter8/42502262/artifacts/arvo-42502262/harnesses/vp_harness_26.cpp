#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct RecvCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvCtx g_recv;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode/send paths proceed. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* Buffers owned by this invocation. */
    const int BUF_SZ = 1024;
    byte* tx_buf = (byte*)malloc(BUF_SZ);
    byte* rx_buf = (byte*)malloc(BUF_SZ);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, BUF_SZ);
    memset(rx_buf, 0, BUF_SZ);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    /* Set the recv stream to the raw fuzz bytes, exactly as delivered. */
    g_recv.data = data;
    g_recv.size = size;
    g_recv.pos = 0;

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, BUF_SZ,
                             rx_buf, BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * ROUTE H8: drive the raw fuzz bytes into the decode region via
     * MqttClient_WaitMessage_ex. This calls MqttClient_WaitType which reads
     * from the recv stream (our fuzz bytes) via MqttPacket_Read, then
     * dispatches to MqttClient_DecodePacket on whatever packet type the first
     * header byte selects -- the same unchecked length-into-fixed-buffer
     * decode that the Unsubscribe PoC hit, reached through a public entry
     * point no accepted harness drives.
     */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    try {
        /* Loop a few times so re-entrant WAIT states can advance through the
         * stream; each call consumes more recv bytes. */
        for (int i = 0; i < 4; i++) {
            rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
            if (rc != MQTT_CODE_SUCCESS && rc != MQTT_CODE_CONTINUE) {
                break;
            }
            /* reset msg stat so the next iteration starts a fresh decode */
            memset(&msg, 0, sizeof(msg));
            if (g_recv.pos >= g_recv.size) {
                break;
            }
        }
    } catch (...) {
        /* Library threw; do not clean up props we don't own. */
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /*
     * Do NOT free msg.*.props here: MqttObject is a union, and freeing a
     * union member whose pointer field was never populated by the decode path
     * walks a wild value. The decode paths we hit own their own transient
     * state; nothing allocated is still referenced by us after the call.
     */

    free(tx_buf);
    free(rx_buf);
    return 0;
}