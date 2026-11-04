#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-invocation feed state for the recv callback */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int my_connect(void* context, const char* host, word16 port,
                      int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || fs->data == nullptr) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (buf_len <= 0) {
        return 0;
    }
    size_t remain = (fs->pos < fs->size) ? (fs->size - fs->pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal network error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return (int)n;
}

static int my_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int my_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Run one decode pass over the given bytes via the public WaitMessage API */
static void run_once(const uint8_t* bytes, size_t len)
{
    if (bytes == nullptr || len == 0) {
        return;
    }

    static const size_t BUF_SIZE = 4096;

    MqttClient client;
    MqttNet net;
    byte* tx_buf = (byte*)malloc(BUF_SIZE);
    byte* rx_buf = (byte*)malloc(BUF_SIZE);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return;
    }

    FeedState fs;
    fs.data = bytes;
    fs.size = len;
    fs.pos = 0;

    memset(&net, 0, sizeof(net));
    net.connect = my_connect;
    net.read = my_recv;
    net.write = my_write;
    net.disconnect = my_disconnect;
    net.context = &fs;

    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, (int)BUF_SIZE,
                             rx_buf, (int)BUF_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the decode path: Read -> DecodePacket -> dispatch on type */
    (void)MqttClient_WaitMessage(&client, 1000);

    free(tx_buf);
    free(rx_buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    /* Anchor: feed the PoC bytes verbatim, exactly as the reference harness
     * hands them to the recv callback that MqttPacket_Read consumes. This
     * reproduces the original DISCONNECT (0x40) route for the seed. */
    run_once(data, size);

    /* Exploration H2: AUTH packet type. Force the fixed-header packet-type
     * nibble to AUTH (0xF0) while keeping every other byte of the input and
     * the byte-to-API mapping identical, so the same props_len / buf_len
     * arithmetic in MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi
     * is exercised with fuzz-controlled remaining-length and property
     * length fields. */
    {
        uint8_t* alt = (uint8_t*)malloc(size);
        if (alt != nullptr) {
            memcpy(alt, data, size);
            /* MQTT_PACKET_TYPE is the high nibble of byte 0. AUTH = 15 (0xF). */
            alt[0] = (uint8_t)((alt[0] & 0x0F) | (MQTT_PACKET_TYPE_AUTH << 4));
            run_once(alt, size);
            free(alt);
        }
    }

    return 0;
}