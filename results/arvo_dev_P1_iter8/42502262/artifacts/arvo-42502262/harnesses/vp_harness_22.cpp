#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H8: drive the recorded PoC bytes into MqttClient_DecodePacket via
 * MqttClient_WaitMessage_ex. This routes through MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket just like the
 * unsubscribe PoC, but through a DIFFERENT public entry point that lets
 * the first header byte (the packet type nibble) select whatever decode
 * branch the fuzzer wants. The whole fuzz buffer is served as the recv
 * stream so buf_len (bytes "received") and the on-wire declared field
 * lengths are both fuzzer-controlled -- the exact rx_len-vs-declared
 * mismatch at the root of this bug.
 *
 * We also exercise MqttPacket_TypeDesc and MqttClient_ReturnCodeToString
 * (not yet covered by the set) on the resulting state to open route
 * coverage even when no crash occurs.
 */

namespace {

struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvStream g_stream;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (g_stream.pos < g_stream.size)
                        ? (g_stream.size - g_stream.pos) : 0;
    if (remain == 0) {
        /* no more bytes to deliver -> emulate closed/error connection */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything is written */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least the MQTT fixed header minimum to reach the decode. */
    if (size < 2) {
        return 0;
    }

    /* Serve the full fuzz buffer as the recv stream, verbatim (anchor). */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    MqttClient client;
    MqttNet    net;

    /* RX/TX buffers sized exactly to the input so that the decode runs
     * against a tight allocation -- a declared length exceeding the
     * actually-received bytes overruns by exactly one, as in the PoC. */
    size_t buf_len = size;
    if (buf_len < 16) {
        buf_len = 16;
    }

    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = NULL;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, (int)buf_len,
                                 rx_buf, (int)buf_len,
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Let the V5 property-decode branches be reachable; the first
         * byte of the input is enough entropy to pick a protocol level. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* The NEW ROUTE: deliver whatever packet the wire describes
         * directly through WaitMessage, so the type nibble in data[0]
         * selects the decode branch (PUBLISH / *_ACK / AUTH / etc.). */
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));

        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);

        /* Exercise not-yet-covered descriptor helpers on resulting state. */
        MqttPacketType pt =
            (MqttPacketType)MQTT_PACKET_TYPE_GET(rx_buf[0]);
        volatile const char* d1 = MqttPacket_TypeDesc(pt);
        volatile const char* d2 = MqttClient_ReturnCodeToString(rc);
        (void)d1; (void)d2;

#ifdef WOLFMQTT_V5
        /* Release any properties the decode may have attached. */
        if (msg.connect_ack.props != NULL) {
            MqttClient_PropsFree(msg.connect_ack.props);
        }
        if (msg.publish.props != NULL) {
            MqttClient_PropsFree(msg.publish.props);
        }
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