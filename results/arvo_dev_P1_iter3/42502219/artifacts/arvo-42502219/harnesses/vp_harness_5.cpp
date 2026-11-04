#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feeder that supplies the fuzz bytes to the client's recv callback,
 * exactly like the reference harness does (raw stream, no re-encoding). */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_pos = 0;
}

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_pos <= g_size) ? (g_size - g_pos) : 0;
    if (remain == 0) {
        /* No more data: emulate a closed/errored connection. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_msg_cb(MqttClient *client, MqttMessage *message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Point the recv callback feeder at the raw fuzz bytes.  This is the
     * same bytes-to-API mapping as the reference harness: the whole input
     * is the network byte stream that MqttPacket_Read consumes, and
     * rx_buf[0] (the packet-type byte) selects the decode path. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    /* Fixed-size rx/tx buffers; this is the allocation that sizes the
     * memory the overflow reads past (reference harness Initialize()). */
    const int buf_len = 1024;
    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, buf_len, rx_buf, buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding paths (MqttDecode_Props /
     * MqttDecode_Vbi) are exercised for AUTH, DISCONNECT, CONNECT_ACK, etc. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    client.enable_eof_recv = 1;
#endif

    /* Drive the public wait entry point.  MqttClient_WaitMessage ->
     * WaitType -> MqttPacket_Read (pulls our fuzz bytes into rx_buf) ->
     * MqttClient_DecodePacket, which dispatches on rx_buf[0] to the
     * per-type decoder.  For 0xF0 this is MqttDecode_Auth (H2), for 0x40
     * MqttDecode_Disconnect (the original PoC path); both feed
     * MqttDecode_Props/MqttDecode_Vbi with the unchecked length arithmetic. */
    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(&client, 1000);
        if (rc < 0) {
            break;
        }
        if (g_pos >= g_size) {
            break;
        }
    }

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);

    return 0;
}