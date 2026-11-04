#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- recv stream state: feed raw (data,size) as the network byte stream ----
namespace {
struct RecvStream {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

RecvStream g_stream;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.len)
                       ? (g_stream.len - g_stream.pos) : 0;
    if (avail == 0) {
        /* no more bytes: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.buf + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---- feed the raw PoC bytes as the recv stream (same as reference) ---- */
    g_stream.buf = data;
    g_stream.len = size;
    g_stream.pos = 0;

    /* fixed-size tx/rx buffers large enough for header handling */
    const int BUF_LEN = 1024;
    byte* tx_buf = (byte*)malloc(BUF_LEN);
    byte* rx_buf = (byte*)malloc(BUF_LEN);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, BUF_LEN);
    memset(rx_buf, 0, BUF_LEN);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                                 tx_buf, BUF_LEN,
                                 rx_buf, BUF_LEN,
                                 /*cmd_timeout_ms*/ 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

    #ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif

        /* ----------------------------------------------------------------
         * H8 route: MqttClient_WaitMessage_ex. This lets ANY packet type
         * selected by the first header byte of the raw stream reach
         * MqttClient_WaitType -> MqttClient_HandlePacket -> DecodePacket,
         * driving whatever decode branch the type nibble selects, with all
         * length/count fields owned by the fuzzer input.
         *
         * MqttObject is a union whose members all begin with MqttMsgStat,
         * so a single zeroed MqttObject is a valid caller buffer for every
         * packet type. We must NOT touch union members as if they were
         * distinct after decode (that was the earlier harness's own bug).
         * ---------------------------------------------------------------- */
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));

        rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 1000);
        (void)rc;

        /* Free only properties the library actually populated, via its own
         * accessor. After WaitMessage_ex the parsed object's stat tells us
         * which union member is live; but to avoid any ownership confusion we
         * free through whichever props pointer the library owns for the
         * decoded type. The decoded packet type is reflected by the first
         * field. We take a conservative approach: do not free anything the
         * harness cannot be sure the library allocated. */
        (void)msg;
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}