#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ------------------------------------------------------------------ */
/* In-memory fake network: the fuzzer owns every byte the client reads */
/* ------------------------------------------------------------------ */
static std::vector<uint8_t> g_stream;
static size_t g_pos = 0;

static int fz_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fz_read(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t left = g_stream.size() - g_pos;
    if (left == 0) return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len < left ? (size_t)buf_len : left;
    memcpy(buf, g_stream.data() + g_pos, n);
    g_pos += n;
    return (int)n;
}

#ifdef WOLFMQTT_SN
static int fz_peek(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t left = g_stream.size() - g_pos;
    if (left == 0) return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len < left ? (size_t)buf_len : left;
    memcpy(buf, g_stream.data() + g_pos, n);
    return (int)n;
}
#endif

static int fz_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int fz_msg_cb(MqttClient *client, MqttMessage *msg, byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

#ifdef WOLFMQTT_SN
/* SN message types handled by SN_Client_HandlePacket */
static const uint8_t kSnTypes[] = {
    0x02, /* GWINFO */
    0x05, /* CONNACK */
    0x06, /* WILLTOPICREQ */
    0x08, /* WILLMSGREQ */
    0x0A, /* REGISTER */
    0x0B, /* REGACK */
    0x0C, /* PUBLISH */
    0x0D, /* PUBACK */
    0x0E, /* PUBCOMP */
    0x0F, /* PUBREC */
    0x10, /* PUBREL */
    0x13, /* SUBACK */
    0x15, /* UNSUBACK */
    0x18, /* WILLTOPICRESP */
    0x19, /* WILLMSGRESP */
    0x1A, /* DISCONNECT */
};
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
#ifdef WOLFMQTT_SN
    if (size < 3) return 0;

    /* ---- carve the SN frame container from fuzz bytes --------------- */
    /* MQTT-SN framing: 1-byte length (or 0x01 + 2-byte length), 1-byte
     * msg type, then body.  We own the length byte and msg type outright
     * so the fuzzer can desync them from the real received length. */

    const uint8_t type_sel = data[0] % (uint8_t)(sizeof(kSnTypes) / sizeof(kSnTypes[0]));
    const uint8_t sn_msg_type = kSnTypes[type_sel];
    const uint8_t len_field = data[1];            /* attacker-controlled length byte */

    const uint8_t *body = data + 2;
    size_t body_len = size - 2;

    /* Build the on-wire SN frame: [len][type][body...].
     * len_field is DELIBERATELY not clamped to body size — the whole point
     * is to let it over/under-state the real length. */
    g_stream.clear();
    g_stream.push_back(len_field);
    g_stream.push_back(sn_msg_type);
    g_stream.insert(g_stream.end(), body, body + body_len);
    g_pos = 0;

    /* ---- initialise client + fake net (per input; cheap) ----------- */
    static std::vector<uint8_t> tx_buf, rx_buf;
    tx_buf.assign(1024, 0);
    rx_buf.assign(1024, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fz_connect;
    net.read       = fz_read;
    net.write      = fz_write;
    net.disconnect = fz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, fz_msg_cb,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return 0;

    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;

    /* ---- drive the SN wait loop -> SN_Client_HandlePacket ---------- */
    /* SN_Client_WaitType with ANY type lets any of the SN frames above
     * flow to SN_Client_HandlePacket, where buf_len arithmetic and
     * SN_Decode_* read client->rx_buf trusting the length field. */
    SN_Object sn_obj;
    memset(&sn_obj, 0, sizeof(sn_obj));

    rc = SN_Client_WaitType(&client, &sn_obj, SN_MSG_TYPE_ANY, 0, 1000);
    (void)rc;

    return 0;
#else
    (void)data; (void)size;
    return 0;
#endif
}