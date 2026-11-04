#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- feed state for the recv callback ----
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remain = (g_pos <= g_size) ? (g_size - g_pos) : 0;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb_dummy(MqttClient *client, MqttMessage *message,
    byte msg_new, byte msg_done)
{
    (void)client;
    (void)message;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

// Run the fuzz bytes (as a socket stream) through the public WaitMessage API.
static void run_once(const uint8_t* bytes, size_t len)
{
    static byte tx_buf[2048];
    static byte rx_buf[4096];

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read    = fuzz_recv;
    net.write   = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
            tx_buf, (int)sizeof(tx_buf),
            rx_buf, (int)sizeof(rx_buf),
            1000);
        if (rc != MQTT_CODE_SUCCESS)
            return;
    } catch (...) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* point the recv stream at this buffer */
    g_data = bytes;
    g_size = len;
    g_pos  = 0;

    /* msg must start in the BEGIN state so the client parses a fresh packet */
    memset(&client.msg, 0, sizeof(client.msg));

    try {
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return;
    }

    /* free any properties the decoders attached to msg objects */
    try {
#ifdef WOLFMQTT_V5
        /* the union members all begin with MqttMsgStat; props pointers
           live inside the specific structs. Let library-owned buffers be. */
#endif
    } catch (...) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* ANCHOR: feed the raw PoC bytes straight through, exactly as the
       reference harness's recv callback would, so the recorded DISCONNECT
       PoC reaches MqttDecode_Vbi unchanged. */
    run_once(data, size);

    /* EXPLORE (H2): rewrite the fixed-header packet-type nibble to CONNACK
       (0x20) so MqttClient_DecodePacket dispatches into
       MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
       The fuzzer still owns remaining-length, connack flags, reason code,
       props_len VBI and the property bytes (all carved from the input). */
    {
        size_t n = size;
        uint8_t* buf = (uint8_t*)malloc(n);
        if (buf) {
            memcpy(buf, data, n);
            /* force CONNACK type (0x20); keep flags nibble from input */
            buf[0] = (uint8_t)(0x20 | (buf[0] & 0x0F));
            run_once(buf, n);
            free(buf);
        }
    }

    /* EXPLORE (sibling dialects reached via same DecodePacket switch):
       cycle the packet-type nibble through the other v5 property-bearing
       packets so the fuzzer can drive PUBLISH, PUBACK/REC/REL/COMP,
       SUBACK, UNSUBACK, AUTH property decoders too. The specific type is
       selected by a byte carved from the tail of the input. */
    {
        static const uint8_t types[] = {
            0x30, /* PUBLISH */
            0x40, /* PUBACK  */
            0x50, /* PUBREC  */
            0x62, /* PUBREL (flags 0x2) */
            0x70, /* PUBCOMP */
            0x90, /* SUBACK  */
            0xB0, /* UNSUBACK */
            0xF0, /* AUTH    */
        };
        uint8_t sel = data[size - 1] % (uint8_t)(sizeof(types) / sizeof(types[0]));
        size_t n = size;
        uint8_t* buf = (uint8_t*)malloc(n);
        if (buf) {
            memcpy(buf, data, n);
            buf[0] = types[sel];
            run_once(buf, n);
            free(buf);
        }
    }

    return 0;
}