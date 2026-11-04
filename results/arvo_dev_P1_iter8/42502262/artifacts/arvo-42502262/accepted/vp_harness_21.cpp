#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* State feeding the recv callback with the raw fuzz bytes (same mapping the
 * reference harness uses: the fuzz bytes ARE the incoming socket stream). */
namespace {
struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

RecvState g_recv;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---- recv stream setup (faithful PoC byte mapping) ---- */
    g_recv.data = data;
    g_recv.size = size;
    g_recv.pos  = 0;

    /* ---- buffers owned by the harness ---- */
    static const int kTxLen = 1024;
    static const int kRxLen = 1024;

    byte* tx_buf = (byte*)malloc(kTxLen);
    byte* rx_buf = (byte*)malloc(kRxLen);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kTxLen);
    memset(rx_buf, 0, kRxLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read    = mqtt_recv_cb;
    net.write   = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = NULL;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kTxLen, rx_buf, kRxLen,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Build the AUTH object and drive MqttClient_Auth ----
     * MqttClient_Auth -> MqttClient_WaitType waits for an AUTH packet and
     * dispatches the AUTH decode branch in MqttClient_DecodePacket on the
     * fuzzed recv stream. The reason code / property lengths are owned by the
     * fuzzer (carved from the stream bytes themselves, which drive the
     * MqttDecode_Auth helper). */
    try {
#ifdef WOLFMQTT_V5
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* Request/continue AUTH; the incoming packet drives the decode. */
        auth.reason_code = MQTT_REASON_CONT_AUTH;

        rc = MqttClient_Auth(&client, &auth);
        (void)rc;

        /* The library owns auth.ack-style props it allocated during decode;
         * free them through the project's own helper only if non-NULL, and
         * clear the pointer afterwards so we never double-handle. */
        if (auth.props != NULL) {
            MqttClient_PropsFree(auth.props);
            auth.props = NULL;
        }
#else
        /* Non-V5 build: still route bytes through the decode path via a
         * generic wait on an incoming message. */
        MqttObject obj;
        memset(&obj, 0, sizeof(obj));
        rc = MqttClient_WaitMessage_ex(&client, &obj, 1000);
        (void)rc;
#endif
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}