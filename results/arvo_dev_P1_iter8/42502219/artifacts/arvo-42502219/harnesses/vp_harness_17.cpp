#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 2048
#endif

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedCtx g_ctx;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_ctx.pos < g_ctx.size) ? (g_ctx.size - g_ctx.pos) : 0;
    if (remain == 0) {
        /* no more data: signal error so MqttPacket_Read stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

int msg_cb(MqttClient* client, MqttMessage* message, byte new_msg, byte complete) {
    (void)client; (void)message; (void)new_msg; (void)complete;
    return MQTT_CODE_SUCCESS;
}

static byte g_tx_buf[MAX_BUFFER_SIZE];
static byte g_rx_buf[MAX_BUFFER_SIZE];

/* Run the WaitMessage path over a supplied byte buffer */
void run_wait(const uint8_t* bytes, size_t len, byte protocol_level) {
    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = protocol_level;
#else
    (void)protocol_level;
#endif

    g_ctx.data = bytes;
    g_ctx.size = len;
    g_ctx.pos = 0;

    MqttClient_WaitMessage(&client, 1000);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    if (size > MAX_BUFFER_SIZE) size = MAX_BUFFER_SIZE;

    /* ANCHOR: feed the fuzz bytes verbatim, exactly like the reference
     * harness does (raw bytes -> recv callback -> MqttClient_WaitMessage).
     * The recorded PoC reproduces here unchanged. */
    try {
        run_wait(data, size, 5);
    } catch (...) {
        return 0;
    }

    /* EXPLORE (H2): splice a MQTT v5 CONNACK fixed header in front of the
     * fuzz-owned property/variable-header bytes so MqttClient_DecodePacket
     * dispatches to MqttDecode_ConnectAck -> MqttDecode_Props ->
     * MqttDecode_Vbi. The fuzzer owns the remaining-length, connack flags,
     * reason byte, props_len VBI and property bytes. */
    {
        /* Use the original fuzz bytes as the CONNACK body; keep the first
         * byte (remaining length) fuzzer-controlled by reusing data[0..]. */
        size_t body_len = size;
        size_t total = body_len + 2; /* type byte + remaining-length byte */
        if (total <= MAX_BUFFER_SIZE) {
            uint8_t buf[MAX_BUFFER_SIZE];
            buf[0] = MQTT_PACKET_TYPE_CONNECT_ACK << 4; /* 0x20 */
            /* remaining length: let the body itself supply it. Use a
             * fuzzer-derived value (first body byte) so the whole range is
             * reachable; cap the continuation so it's a single VBI byte of
             * attacker choice but keep it within buffer semantics. */
            buf[1] = data[0];
            memcpy(buf + 2, data, body_len);
            try {
                run_wait(buf, total, 5);
            } catch (...) {
                return 0;
            }
        }
    }

    return 0;
}