#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// --- Fake network backing the client's recv, fed directly from fuzz bytes ---
namespace {

static const uint8_t* g_data = nullptr;
static size_t         g_size = 0;
static size_t         g_pos  = 0;

static uint8_t* g_tx_buf = nullptr;
static uint8_t* g_rx_buf = nullptr;
static const int RXTX_SIZE = 1024; // intentionally larger than typical packet

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

// Feed fuzz input directly, no re-encoding: this is the "fake read" the
// reference harness uses so the recorded PoC bytes land in rx_buf unchanged.
static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_pos >= g_size) {
        return MQTT_CODE_ERROR_NETWORK; // no more data -> bail cleanly
    }
    size_t avail = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    // Pretend everything was written successfully.
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

struct ClientHolder {
    MqttClient client;
    MqttNet    net;
    bool       inited = false;
};

static ClientHolder* g_holder = nullptr;

static ClientHolder* get_client()
{
    if (g_holder && g_holder->inited) {
        return g_holder;
    }

    g_holder = new ClientHolder();
    memset(&g_holder->client, 0, sizeof(MqttClient));
    memset(&g_holder->net, 0, sizeof(MqttNet));

    g_tx_buf = (uint8_t*)malloc(RXTX_SIZE);
    g_rx_buf = (uint8_t*)malloc(RXTX_SIZE);
    if (!g_tx_buf || !g_rx_buf) {
        // Leave inited false; harness will just bail.
        return nullptr;
    }

    g_holder->net.connect    = mqtt_connect_cb;
    g_holder->net.read       = mqtt_recv_cb;
    g_holder->net.write      = mqtt_write_cb;
    g_holder->net.disconnect = mqtt_disconnect_cb;
    g_holder->net.context    = g_holder;

    int rc = MqttClient_Init(&g_holder->client, &g_holder->net,
                             NULL,
                             g_tx_buf, RXTX_SIZE,
                             g_rx_buf, RXTX_SIZE,
                             1000 /*cmd timeout*/);
    if (rc != MQTT_CODE_SUCCESS) {
        return nullptr;
    }

    g_holder->inited = true;
    return g_holder;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;

    ClientHolder* h = get_client();
    if (!h) return 0;
    MqttClient* client = &h->client;

    // Force MQTT v5 so the property path is taken inside the decoders.
#ifdef WOLFMQTT_V5
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // Build an UNSUBACK (0xB0) v5 container in-harness, then splice the fuzz
    // bytes into the fields that matter (remaining-length, packet-id,
    // property-length and the properties blob). We hand the whole buffer to
    // the fake recv so MqttClient_Unsubscribe -> WaitType -> DecodePacket ->
    // MqttDecode_UnsubscribeAck -> MqttDecode_Props sees attacker-controlled
    // property lengths against an rx_buf that may be shorter than claimed.
    //
    // Scaffold layout:
    //   [0] 0xB0 fixed header type
    //   [1] remaining-length VBI  (carved from fuzz byte -> attacker control)
    //   [2..3] packet id (2 bytes)
    //   [4] property-length VBI   (carved from fuzz bytes -> attacker control)
    //   [...] properties + per-topic reason codes (fuzz-owned)
    //
    // Carve the controlling fields explicitly and give libFuzzer the whole
    // range (no clamping to "safe" values).

    // We prepend a tiny fixed scaffold, then append the raw fuzz bytes so the
    // decoder's buf_len arithmetic can be pushed past the received length.
    static uint8_t pkt[2048];
    size_t p = 0;

    // Fixed header: UNSUBACK
    pkt[p++] = MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK << 4; // 0xB0

    // remaining-length: take from first fuzz byte directly (single-byte VBI,
    // may claim far more than we actually supply -> desync).
    uint8_t rl = data[0];
    if (rl & 0x80) rl &= 0x7F; // keep it a single VBI byte
    pkt[p++] = rl;

    // packet id (2 bytes) - from fuzz
    pkt[p++] = data[1];
    pkt[p++] = (size >= 3) ? data[2] : 0x00;

    // property-length VBI - from fuzz (attacker controlled, single byte)
    uint8_t plen = (size >= 4) ? data[3] : 0x00;
    if (plen & 0x80) plen &= 0x7F;
    pkt[p++] = plen;

    // Remaining fuzz bytes become the properties + reason-code payload.
    size_t off = 4;
    if (off < size) {
        size_t avail = size - off;
        size_t room  = sizeof(pkt) - p;
        if (avail > room) avail = room;
        memcpy(pkt + p, data + off, avail);
        p += avail;
    }

    // Publish the spliced packet to the fake recv stream.
    g_data = pkt;
    g_size = p;
    g_pos  = 0;

    // Route in via the public Unsubscribe entry point (not exercised by the
    // accepted set). The encode side writes to tx_buf (ignored by our write
    // cb); the wait side reads our crafted UNSUBACK via the fake recv and
    // decodes it, driving the vulnerable property arithmetic.
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    MqttTopic topics[1];
    memset(topics, 0, sizeof(topics));
    static const char* topic_filter = "a";
    topics[0].topic_filter = topic_filter;
    topics[0].qos = MQTT_QOS_0;

    unsub.packet_id  = (word16)((data[1] << 8) | ((size >= 3) ? data[2] : 0));
    unsub.topic_count = 1;
    unsub.topics      = topics;

    int rc = MqttClient_Unsubscribe(client, &unsub);
    (void)rc;

    // Also try a generic WaitMessage consume of whatever remains in the
    // stream, exercising the WaitType->DecodePacket path once more with the
    // same attacker-controlled container (anchors the PoC byte mapping too).
    g_pos = 0; // replay the same bytes through the generic wait path
    // reset message state so WaitType starts fresh
    memset(&client->msg, 0, sizeof(client->msg));
    client->packet.stat = MQTT_PK_BEGIN;
    rc = MqttClient_WaitMessage(client, 1000);
    (void)rc;

    // Free any properties the decoders may have attached to the client msg,
    // but only via the library's own API (never free buffers the client owns).
#ifdef WOLFMQTT_V5
    if (client->msg.unsubscribe_ack.props) {
        MqttProps_Free(client->msg.unsubscribe_ack.props);
        client->msg.unsubscribe_ack.props = NULL;
    }
    if (unsub.ack.props) {
        MqttProps_Free(unsub.ack.props);
        unsub.ack.props = NULL;
    }
#endif

    return 0;
}