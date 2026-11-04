#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_fs;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_fs.size - g_fs.pos;
    if (remain == 0) {
        /* no more data: signal error so the client stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_fs.data + g_fs.pos, n);
    g_fs.pos += n;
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

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    /* Reference-harness-equivalent buffers */
    static const int kBufSize = 4096;
    static byte tx_buf[4096];
    static byte rx_buf[4096];

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    g_fs.data = data;
    g_fs.size = size;
    g_fs.pos = 0;

    int rc = MqttClient_Init(&client, &net, nullptr, tx_buf, kBufSize,
                             rx_buf, kBufSize, 1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Ensure v5 property parsing paths are taken (CONNACK/DISCONNECT props) */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the receive/decode path with the fuzz bytes.
       MqttClient_WaitMessage -> WaitType -> MqttPacket_Read -> recv(fuzz)
       -> MqttClient_DecodePacket -> (DISCONNECT/CONNACK/PUBLISH/...)
       -> MqttDecode_Props -> MqttDecode_Vbi */
    try {
        MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}