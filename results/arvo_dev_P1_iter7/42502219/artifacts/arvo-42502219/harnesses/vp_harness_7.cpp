#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input network stream state. The recv callback serves the fuzz bytes
 * verbatim to MqttPacket_Read, exactly like the reference harness's recv(). */
namespace {
struct NetStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static NetStream g_stream;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_BAD_ARG;

    size_t avail = (g_stream.pos < g_stream.size)
                       ? (g_stream.size - g_stream.pos)
                       : 0;
    if (avail == 0) {
        /* No more bytes: emulate a closed/errored transport so the reader
         * stops rather than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded; we never actually send anything. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Static one-time library/client setup, mirroring the reference harness
 * Initialize() allocation of rx_buf / tx_buf. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_size;
    int        rx_size;
    bool       ok;

    Harness() : tx_buf(nullptr), rx_buf(nullptr),
                tx_size(0), rx_size(0), ok(false) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        rx_size = 1024;
        tx_size = 1024;
        rx_buf = (byte*)malloc(rx_size);
        tx_buf = (byte*)malloc(tx_size);
        if (rx_buf == nullptr || tx_buf == nullptr)
            return;

        net.connect = mqtt_connect_cb;
        net.read    = mqtt_recv_cb;
        net.write   = mqtt_write_cb;
        net.disconnect = mqtt_disconnect_cb;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf, tx_size,
                                 rx_buf, rx_size,
                                 1000 /*cmd_timeout_ms*/);
        if (rc != MQTT_CODE_SUCCESS)
            return;

#ifdef WOLFMQTT_V5
        /* v5: properties are only decoded when protocol_level == 5. This is
         * the controlling precondition for the whole props/Vbi overflow. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

static Harness* g_harness = nullptr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    if (g_harness == nullptr) {
        g_harness = new Harness();
    }
    if (g_harness == nullptr || !g_harness->ok)
        return 0;

    MqttClient* client = &g_harness->client;

    /* Feed the raw fuzz bytes to the net read callback verbatim, exactly as
     * the reference harness streams them into MqttPacket_Read. The packet-type
     * nibble in data[0] selects which MqttDecode_* runs: a 0x3x byte reaches
     * MqttDecode_Publish (H3), a 0x4x byte reaches DISCONNECT-style paths,
     * 0x9x -> SUBACK, 0xFx -> AUTH, etc. We do NOT force a fixed type byte so
     * the PoC still reproduces and mutations explore siblings. */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    /* Reset per-input packet/message state so each input starts fresh at
     * MQTT_MSG_BEGIN; the client buffers are owned by the library and reused. */
    client->packet.stat = MQTT_PK_BEGIN;
    client->packet.buf_len = 0;
    memset(&client->msg, 0, sizeof(client->msg));

    /* Anchored call: drives MqttClient_WaitMessage ->
     * MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     * MqttClient_DecodePacket -> MqttDecode_Publish / MqttDecode_Props /
     * MqttDecode_Vbi. This is the route no accepted harness takes. */
    int rc = MqttClient_WaitMessage(client, 1000);
    (void)rc;

    /* Free any properties the decode allocated and hung off the message
     * union, so the parsed-but-owned property list does not leak across
     * inputs. MqttProps_Free tolerates NULL. */
#ifdef WOLFMQTT_V5
    MqttProps_Free(client->msg.publish.props);
    client->msg.publish.props = nullptr;
    MqttProps_Free(client->msg.disconnect.props);
    client->msg.disconnect.props = nullptr;
    MqttProps_Free(client->msg.connect_ack.props);
    client->msg.connect_ack.props = nullptr;
    MqttProps_Free(client->msg.publish_resp.props);
    client->msg.publish_resp.props = nullptr;
    MqttProps_Free(client->msg.auth.props);
    client->msg.auth.props = nullptr;
#endif

    g_stream.data = nullptr;
    g_stream.size = 0;
    g_stream.pos  = 0;

    return 0;
}