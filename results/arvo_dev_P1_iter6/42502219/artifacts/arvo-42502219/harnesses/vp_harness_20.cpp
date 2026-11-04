#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------- fake network layer: feed fuzz bytes into the client's rx path ------- */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedState g_feed = { nullptr, 0, 0 };

static int fake_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fake_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.off < g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (avail == 0) {
        /* nothing more to feed: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int fake_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet went out */
    return buf_len;
}

static int fake_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* VBI encoder: emit an MQTT remaining-length style variable byte integer */
static void emit_vbi(std::vector<uint8_t>& out, uint32_t x)
{
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) b |= 0x80;
        out.push_back(b);
    } while (x);
}

/* ------------------------- one-time client scaffolding ------------------------ */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

struct ClientCtx {
    MqttClient client;
    MqttNet    net;
    byte       rx_buf[RX_BUF_SZ];
    byte       tx_buf[TX_BUF_SZ];
    bool       inited;
};

static ClientCtx g_ctx = {};

static void reset_client()
{
    memset(&g_ctx.client, 0, sizeof(g_ctx.client));
    memset(&g_ctx.net, 0, sizeof(g_ctx.net));
    memset(g_ctx.rx_buf, 0, sizeof(g_ctx.rx_buf));
    memset(g_ctx.tx_buf, 0, sizeof(g_ctx.tx_buf));

    g_ctx.net.connect    = fake_connect;
    g_ctx.net.read       = fake_recv;
    g_ctx.net.write      = fake_write;
    g_ctx.net.disconnect = fake_disconnect;
    g_ctx.net.context    = &g_ctx;

    MqttClient_Init(&g_ctx.client, &g_ctx.net,
                    /* msg_cb */ nullptr,
                    g_ctx.tx_buf, TX_BUF_SZ,
                    g_ctx.rx_buf, RX_BUF_SZ,
                    /* cmd_timeout_ms */ 1000);

#ifdef WOLFMQTT_V5
    /* force v5 so the property-length / MqttDecode_Props path is taken */
    g_ctx.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

} /* namespace */

/* ------------------------------- the harness -------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;

    /*
     * Build an MQTT v5 UNSUBACK (type 0xB0) container around the fuzz bytes.
     *
     * Wire layout the decoder expects:
     *   [0xB0]              fixed-header type
     *   [remaining-len VBI] fixed-header remaining length
     *   [packet id : 2]     variable header
     *   [prop-len VBI]      property length  (fuzzer owns this)
     *   [properties ...]    (fuzzer owns these)
     *   [reason codes ...]  per-topic
     *
     * Root cause under test: MqttDecode_UnsubscribeAck -> MqttDecode_Props
     * trusts the property-length VBI and each property's own size without
     * checking against the received buffer length; a property that pushes
     * buf past the end makes buf_len-(buf-pbuf) wrap, so the next
     * MqttDecode_Vbi over-reads.  We hand the fuzzer direct control of the
     * property-length VBI and the raw property bytes, and we DELIBERATELY do
     * not clamp the remaining-length field so that it may also desync the
     * buffer arithmetic (overlaps H7's remain_len vs props_len violation but
     * via the UNSUBACK entry point, which no accepted harness drives).
     */

    /* carve controlling fields from the first bytes */
    uint16_t packet_id = (uint16_t)((data[0] << 8) | data[1]);

    size_t pos = 2;

    /* property-length VBI value, controlled by the fuzzer (unclamped) */
    uint32_t prop_len_val = 0;
    if (pos < size) prop_len_val = data[pos++];
    if (pos < size) prop_len_val |= (uint32_t)data[pos++] << 8;

    /* remaining-length override selector: let the fuzzer inflate it */
    uint32_t remain_override = 0;
    bool use_override = false;
    if (pos < size) {
        uint8_t sel = data[pos++];
        if (sel & 0x80) {
            use_override = true;
            remain_override = sel & 0x7F;
            if (pos < size) remain_override |= (uint32_t)data[pos++] << 7;
        }
    }

    /* the rest of the input is the raw property + reason-code payload */
    const uint8_t* payload = data + pos;
    size_t payload_len = (pos <= size) ? (size - pos) : 0;

    /* ---- assemble the UNSUBACK packet ---- */
    std::vector<uint8_t> body;        /* everything after the fixed header */
    body.push_back((uint8_t)(packet_id >> 8));
    body.push_back((uint8_t)(packet_id & 0xFF));
    emit_vbi(body, prop_len_val);
    body.insert(body.end(), payload, payload + payload_len);

    std::vector<uint8_t> pkt;
    pkt.push_back(0xB0);              /* UNSUBACK, flags 0 */

    uint32_t remain = use_override ? remain_override : (uint32_t)body.size();
    emit_vbi(pkt, remain);
    pkt.insert(pkt.end(), body.begin(), body.end());

    /* keep the whole packet within the client's rx buffer capacity */
    if (pkt.size() > RX_BUF_SZ) pkt.resize(RX_BUF_SZ);

    /* ---- one-time init ---- */
    if (!g_ctx.inited) {
        g_ctx.inited = true;
    }
    reset_client();

    /* point the fake recv at our assembled packet */
    g_feed.data = pkt.data();
    g_feed.size = pkt.size();
    g_feed.off  = 0;

    /*
     * Drive the NEW route: issue an UNSUBSCRIBE, which transitions the client
     * through MqttClient_Unsubscribe -> MqttClient_WaitType and makes the
     * client read & decode the UNSUBACK we staged.  This enters
     * MqttDecode_UnsubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi.
     */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    unsub.packet_id   = packet_id ? packet_id : 1;
    unsub.topic_count = 1;
    unsub.topics      = &topic;

    /* this performs the write (fake) then waits for the UNSUBACK we staged */
    (void)MqttClient_Unsubscribe(&g_ctx.client, &unsub);

    /*
     * Also exercise the generic wait route with a freshly staged packet so a
     * second decode pass runs through MqttClient_WaitMessage ->
     * MqttClient_DecodePacket (MQTT_PACKET_TYPE_ANY), which routes the same
     * UNSUBACK bytes into MqttDecode_UnsubscribeAck independent of the
     * pending-response list.
     */
    g_feed.off = 0;
    /* reset message state so WaitMessage starts a fresh read */
    memset(&g_ctx.client.msg, 0, sizeof(g_ctx.client.msg));
    g_ctx.client.packet.stat = MQTT_PK_BEGIN;
    (void)MqttClient_WaitMessage(&g_ctx.client, 1000);

    /* free any properties the decode may have attached */
#ifdef WOLFMQTT_V5
    if (unsub.props) {
        MqttProps_Free(unsub.props);
        unsub.props = nullptr;
    }
#endif

    return 0;
}