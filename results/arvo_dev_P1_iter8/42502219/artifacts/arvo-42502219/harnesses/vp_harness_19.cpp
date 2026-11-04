#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

static int fz_connect(void* context, const char* host, word16 port,
                      int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzCtx* c = &g_ctx;
    if (buf_len <= 0)
        return 0;
    if (c->pos >= c->size)
        return MQTT_CODE_ERROR_NETWORK; /* no more data */
    size_t avail = c->size - c->pos;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return (int)n;
}

static int fz_write(void* context, const byte* buf, int buf_len,
                    int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte new_msg,
                  byte msg_done) {
    (void)client; (void)message; (void)new_msg; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    /* Buffers large enough to hold the fuzz payload. */
    static const int kBufSize = 8192;
    static byte* tx_buf = nullptr;
    static byte* rx_buf = nullptr;
    if (tx_buf == nullptr) {
        tx_buf = (byte*)malloc(kBufSize);
        rx_buf = (byte*)malloc(kBufSize);
        if (tx_buf == nullptr || rx_buf == nullptr)
            return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fz_connect;
    net.read = fz_recv;
    net.write = fz_write;
    net.disconnect = fz_disconnect;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb,
                                 tx_buf, kBufSize,
                                 rx_buf, kBufSize,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decode paths are taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed the raw fuzz bytes directly to the socket read callback, exactly
     * as the reference harness's recv() path delivers mutated bytes. The
     * fixed-header type byte in the PoC selects the packet type; the first
     * PoC byte 0x40 reaches DISCONNECT-ish paths, while a byte of 0x20
     * drives the CONNACK path (H2). We leave the type byte entirely under
     * the fuzzer's control so it can reach any v5 decoder, including
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    g_ctx.data = data;
    g_ctx.size = size;
    g_ctx.pos = 0;

    /* client.msg is a union whose first member starts with MqttMsgStat; the
     * whole client was memset to 0, so msg state == MQTT_MSG_BEGIN (0).
     * client.packet.stat == MQTT_PK_BEGIN (0) likewise. */

    try {
        /* Primary anchor route: WaitMessage drives
         * MqttPacket_Read -> MqttClient_DecodePacket -> type dispatch ->
         * v5 property decode -> MqttDecode_Vbi. */
        MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}