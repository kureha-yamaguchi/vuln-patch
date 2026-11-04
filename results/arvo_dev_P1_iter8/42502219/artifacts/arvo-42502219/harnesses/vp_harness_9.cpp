#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MQTT_MAX_BUF
#define MQTT_MAX_BUF 4096
#endif

/* State for the recv callback: streams the fuzz bytes into the client */
struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_state.pos < g_state.size)
                        ? (g_state.size - g_state.pos) : 0;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void msg_cb_dummy(MqttClient* client, MqttMessage* message,
                         byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    /* Per-input buffers owned by us, sized like the reference harness. */
    static byte* tx_buf = nullptr;
    static byte* rx_buf = nullptr;
    if (tx_buf == nullptr) {
        tx_buf = (byte*)malloc(MQTT_MAX_BUF);
        rx_buf = (byte*)malloc(MQTT_MAX_BUF);
    }
    if (tx_buf == nullptr || rx_buf == nullptr)
        return 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    /* Feed the raw fuzz bytes to the client's recv callback. This is the
     * same byte-to-API mapping the reference harness uses: the socket layer
     * returns these bytes verbatim, MqttPacket_Read assembles them in rx_buf,
     * and MqttClient_DecodePacket dispatches by the first byte's packet type.
     * The recorded PoC therefore flows unchanged into MqttDecode_* parsers. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                                 tx_buf, MQTT_MAX_BUF,
                                 rx_buf, MQTT_MAX_BUF,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;

#ifdef WOLFMQTT_V5
        /* v5 so CONNACK/PUBLISH/DISCONNECT property blocks are parsed,
         * exercising MqttDecode_Props -> MqttDecode_Vbi. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drive the generic wait path repeatedly: each call reads one packet
         * from the stream and dispatches it through MqttClient_DecodePacket,
         * reaching MqttDecode_ConnectAck / Publish / Disconnect / Auth / etc.
         * depending on the (fuzzer-controlled) first byte of each packet. */
        for (int i = 0; i < 8; i++) {
            rc = MqttClient_WaitMessage(&client, 1000);
            if (rc == MQTT_CODE_ERROR_NETWORK)
                break;
            if (g_state.pos >= g_state.size)
                break;
            /* reset per-packet parse state so the next packet is read fresh */
            client.msg.publish.stat = MQTT_MSG_BEGIN;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}