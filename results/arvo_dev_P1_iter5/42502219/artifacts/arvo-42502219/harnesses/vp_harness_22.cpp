#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H6: MqttDecode_UnsubscribeAck sibling route.
 *
 * Root cause: MqttDecode_Props trusts prop_len and the running buffer
 * position without re-checking that the remaining buffer still holds each
 * property's bytes, so a wrapped buf_len is handed to MqttDecode_Vbi.
 *
 * The recorded PoC was shaped for the reference harness, which feeds the raw
 * fuzz bytes into the client's rx_buf and lets MqttClient_WaitMessage ->
 * MqttClient_WaitType -> MqttClient_DecodePacket parse them.  We keep that
 * exact byte-to-API mapping (raw bytes copied to rx_buf, no prefix, no
 * re-encoding) so the PoC still reproduces the DISCONNECT/Props/Vbi crash.
 *
 * To open the NEW route (UNSUBACK -> MqttDecode_UnsubscribeAck) we also drive
 * a second, harness-built UNSUBACK container through the same WaitType path
 * via MqttClient_Unsubscribe, with the fuzzer owning props_len and property
 * payload so the same unchecked-remaining assumption can fire at that site.
 */

static int mqtt_net_connect(void *ctx, const char *host, word16 port,
                            int timeout_ms)
{
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_net_disconnect(void *ctx)
{
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* recv context: serves bytes from a buffer owned by the harness */
struct RecvCtx {
    const uint8_t *buf;
    int len;
    int pos;
};

static int mqtt_net_recv(void *ctx, byte *buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    RecvCtx *rc = static_cast<RecvCtx *>(ctx);
    if (rc == nullptr || rc->buf == nullptr) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    int avail = rc->len - rc->pos;
    if (avail <= 0) {
        /* nothing more to give: emulate closed connection */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = (buf_len < avail) ? buf_len : avail;
    memcpy(buf, rc->buf + rc->pos, n);
    rc->pos += n;
    return n;
}

static int mqtt_net_write(void *ctx, const byte *buf, int buf_len,
                          int timeout_ms)
{
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

/* Globals so the library owns them for the whole process (like the ref
 * harness, which initialises once). */
static MqttClient g_client;
static MqttNet    g_net;
static RecvCtx    g_recv_ctx;
static bool       g_inited = false;

#define RX_BUF_SZ 4096
#define TX_BUF_SZ 4096
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

static void init_once(void)
{
    if (g_inited) {
        return;
    }
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = mqtt_net_connect;
    g_net.read = mqtt_net_recv;
    g_net.write = mqtt_net_write;
    g_net.disconnect = mqtt_net_disconnect;
    g_net.context = &g_recv_ctx;

    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000);

    g_inited = true;
}

/* Reset the per-input parse state so each call starts fresh. */
static void reset_client_state(const uint8_t *src, int src_len)
{
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    /* Reset message/packet decode state. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;

    g_recv_ctx.buf = src;
    g_recv_ctx.len = src_len;
    g_recv_ctx.pos = 0;
}

/* Build an MQTT v5 UNSUBACK container from fuzz bytes.
 *
 * Layout we emit:
 *   [0] fixed header type = 0xB0 (UNSUBACK)
 *   [1..] remaining length VBI (we encode it ourselves to match payload)
 *   payload:
 *       2-byte packet id
 *       props_len VBI  (fuzzer owned, NOT clamped)
 *       property bytes (fuzzer owned)
 *       reason codes    (remaining fuzz bytes)
 *
 * We deliberately let props_len and remaining-length drift away from the real
 * payload length so the wrapped-buf_len assumption in MqttDecode_Props/Vbi can
 * fire at the UnsubscribeAck site.
 */
static int build_unsuback(const uint8_t *data, size_t size,
                          uint8_t *out, int out_cap)
{
    if (size < 4) {
        return -1;
    }
    /* carve controlling fields from the first bytes */
    word16 packet_id = (word16)((data[0] << 8) | data[1]);
    /* props_len taken straight from fuzz bytes (full range, unclamped) */
    word32 props_len = (word32)data[2];
    /* allow a continuation byte so the VBI can span more and exceed buffer */
    size_t off = 3;
    if ((data[2] & 0x80) && size > off) {
        props_len = (props_len & 0x7F) | ((word32)(data[off] & 0x7F) << 7);
        off++;
    }

    /* the rest of the fuzz data is the property/reason payload */
    const uint8_t *payload = data + off;
    size_t payload_len = size - off;

    /* Encode variable portion into a scratch area first so we can compute the
     * fixed-header remaining length. */
    int w = 0;
    uint8_t var[1024];

    /* packet id */
    if (w + 2 > (int)sizeof(var)) return -1;
    var[w++] = (uint8_t)(packet_id >> 8);
    var[w++] = (uint8_t)(packet_id & 0xFF);

    /* props_len VBI (encode faithfully from the value we carved) */
    {
        word32 v = props_len;
        do {
            uint8_t enc = (uint8_t)(v & 0x7F);
            v >>= 7;
            if (v) enc |= 0x80;
            if (w + 1 > (int)sizeof(var)) return -1;
            var[w++] = enc;
        } while (v);
    }

    /* splice payload bytes (properties + reason codes) */
    {
        size_t take = payload_len;
        if (w + (int)take > (int)sizeof(var)) {
            take = sizeof(var) - w;
        }
        memcpy(var + w, payload, take);
        w += (int)take;
    }

    /* Now assemble full packet: type byte + remaining-length VBI + var */
    int p = 0;
    if (p + 1 > out_cap) return -1;
    out[p++] = 0xB0; /* UNSUBACK */

    /* remaining length = size of var */
    {
        word32 rl = (word32)w;
        do {
            uint8_t enc = (uint8_t)(rl & 0x7F);
            rl >>= 7;
            if (rl) enc |= 0x80;
            if (p + 1 > out_cap) return -1;
            out[p++] = enc;
        } while (rl);
    }

    if (p + w > out_cap) return -1;
    memcpy(out + p, var, w);
    p += w;
    return p;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    init_once();

    /* ---- Route A (anchor): feed raw PoC bytes to the client exactly like the
     * reference harness, driving WaitMessage -> WaitType -> DecodePacket, which
     * reaches the DISCONNECT/Props/Vbi crash path for the recorded PoC. ---- */
    {
        reset_client_state(data, (int)size);
        /* WaitMessage reads from rx via net->read and decodes. */
        (void)MqttClient_WaitMessage(&g_client, 100);
    }

    /* ---- Route B (new): build a v5 UNSUBACK container from the same fuzz
     * bytes and drive it through MqttClient_Unsubscribe, whose WaitType call
     * reaches MqttDecode_UnsubscribeAck -> MqttDecode_Props/Vbi, the H6 site.
     * ---- */
    {
        static uint8_t container[2048];
        int clen = build_unsuback(data, size, container, (int)sizeof(container));
        if (clen > 0) {
            reset_client_state(container, clen);

            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));

            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            static const char kTopic[] = "a";
            topics[0].topic_filter = kTopic;

            unsub.packet_id = (word16)((data[0] << 8) | data[1]);
            unsub.topic_count = 1;
            unsub.topics = topics;

            /* This encodes the UNSUBSCRIBE then waits for an UNSUBACK, which it
             * parses out of our fuzz-built rx bytes via WaitType ->
             * DecodePacket -> MqttDecode_UnsubscribeAck. */
            (void)MqttClient_Unsubscribe(&g_client, &unsub);

#ifdef WOLFMQTT_V5
            if (unsub.props) {
                MqttProps_Free(unsub.props);
                unsub.props = NULL;
            }
#endif
        }
    }

    return 0;
}