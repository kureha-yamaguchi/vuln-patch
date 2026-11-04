#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MQTT_PACKET_TYPE_CONNECT_ACK
#define MQTT_PACKET_TYPE_CONNECT_ACK 2
#endif

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

/* recv callback: feed the fuzz stream (our CONNACK container) to the client */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_ctx.pos < g_ctx.size) ? (g_ctx.size - g_ctx.pos) : 0;
    if (remain == 0) {
        /* nothing left: signal error so the client stops cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend we wrote everything (CONNECT packet, etc.) */
    return buf_len;
}

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects, initialized once. */
struct Harness {
    MqttClient client;
    MqttNet net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok;

    Harness() : ok(false) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.resize(1024);
        /* rx_buf must be a modest fixed size; the overflow is relative to it */
        rx_buf.resize(512);

        net.connect = mqtt_connect;
        net.read    = mqtt_recv;
        net.write   = mqtt_write;
        net.disconnect = mqtt_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000 /* cmd timeout ms */);
        if (rc == MQTT_CODE_SUCCESS) {
            ok = true;
        }
    }
};

static Harness* g_harness = nullptr;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (g_harness == nullptr) {
        g_harness = new Harness();
    }
    if (!g_harness->ok)
        return 0;

    /* Need at least a couple of bytes to form a CONNACK tail. */
    if (size < 2)
        return 0;

    /* Build the CONNACK container in the harness:
     *   byte[0] = 0x20 (CONNECT_ACK fixed header type)
     *   then the fuzz bytes verbatim as: remaining-length VBI,
     *   ack flags byte, reason code byte, props-len VBI, property body.
     *
     * We keep the PoC byte-to-API mapping intact: everything after the
     * forced type byte is fuzzer-owned, spliced unmodified. The fuzzer's
     * mutations of the recorded PoC therefore drive the remaining-length
     * VBI, props-len VBI and the BINARY/STRING/STRING_PAIR length prefixes
     * that trigger the unchecked buf advance inside MqttDecode_Props.
     */
    std::vector<uint8_t> stream;
    stream.reserve(size + 1);
    stream.push_back((uint8_t)MQTT_PACKET_TYPE_CONNECT_ACK << 4); /* 0x20 */
    stream.insert(stream.end(), data, data + size);

    /* Reset the recv stream cursor for this input. */
    g_ctx.data = stream.data();
    g_ctx.size = stream.size();
    g_ctx.pos  = 0;

    MqttClient* client = &g_harness->client;

    /* Force the v5 property-decode path: protocol_level must be 5 for
     * MqttDecode_ConnectAck to call MqttDecode_Props. */
#ifdef WOLFMQTT_V5
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset per-input client state so the wait starts fresh each time. */
    client->msg.stat = MQTT_MSG_BEGIN;
    client->packet.stat = MQTT_PK_BEGIN;
    memset(&client->packet, 0, sizeof(client->packet));
    client->packet.stat = MQTT_PK_BEGIN;

    /* Drive the connect handshake. MqttClient_Connect sends the CONNECT
     * (swallowed by mqtt_write) and then waits for the CONNACK, which our
     * recv callback delivers from the fuzz stream. That wait routes:
     *   MqttClient_Connect -> MqttClient_WaitType
     *     -> MqttClient_DecodePacket -> MqttDecode_ConnectAck
     *       -> MqttDecode_Props -> MqttDecode_Vbi   (the crash region)
     */
    MqttConnect mc;
    memset(&mc, 0, sizeof(mc));
    mc.keep_alive_sec = 60;
    mc.clean_session  = 1;
    mc.client_id      = "f";
#ifdef WOLFMQTT_V5
    mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    (void)MqttClient_Connect(client, &mc);

    /* Free any properties the decode may have attached to the ack object,
     * to keep per-input memory bounded. The library owns the rx buffer, so
     * we only free decoder-allocated prop lists. */
#ifdef WOLFMQTT_V5
    if (mc.ack.props != NULL) {
        MqttProps_Free(mc.ack.props);
        mc.ack.props = NULL;
    }
#endif

    return 0;
}