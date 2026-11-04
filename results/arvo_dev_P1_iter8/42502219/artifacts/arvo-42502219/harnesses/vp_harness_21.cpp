#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Per-input recv state: feed the raw fuzz bytes straight into rx_buf,
 * exactly like the reference harness's recv() path. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static int fuzz_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remain = (fs->off < fs->size) ? (fs->size - fs->off) : 0;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, fs->data + fs->off, n);
    fs->off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
    byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

#define RXTX_SZ 8192

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    FeedState fs;
    fs.data = data;
    fs.size = size;
    fs.off  = 0;

    static byte* rx_buf = nullptr;
    static byte* tx_buf = nullptr;
    if (rx_buf == nullptr) {
        rx_buf = (byte*)malloc(RXTX_SZ);
        tx_buf = (byte*)malloc(RXTX_SZ);
    }
    if (rx_buf == nullptr || tx_buf == nullptr)
        return 0;

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &fs;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
            tx_buf, RXTX_SZ, rx_buf, RXTX_SZ, 5000);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Make sure the v5 property-parsing paths are enabled so that
     * CONNACK / DISCONNECT / PUBLISH etc. decode their property blocks,
     * which is where MqttDecode_Props -> MqttDecode_Vbi lives. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the generic wait loop: this dispatches via
     * MqttClient_WaitMessage -> MqttClient_WaitType -> MqttClient_DecodePacket
     * which selects the decoder from the fixed-header packet type byte,
     * reaching MqttDecode_ConnectAck / MqttDecode_Disconnect / etc. and
     * their MqttDecode_Props -> MqttDecode_Vbi property parsing. The raw
     * fuzz bytes are the on-the-wire packet, consumed through recv() into
     * rx_buf exactly as the reference harness feeds them. */
    try {
        for (int i = 0; i < 8; i++) {
            if (fs.off >= fs.size)
                break;
            int rc = MqttClient_WaitMessage(&client, 5000);
            if (rc < 0)
                break;
            /* reset message state so the loop can decode the next packet */
            memset(&client.msg, 0, sizeof(client.msg));
            client.packet.buf_len = 0;
            client.packet.stat = MQTT_PK_BEGIN;
            client.read.pos = 0;
            client.read.len = 0;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}