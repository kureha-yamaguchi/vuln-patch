#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * Harness state: a single MqttClient driven off an in-memory stream. *
 * The reference harness feeds the fuzz bytes straight into the recv  *
 * callback and lets MqttClient_WaitMessage parse the packet type     *
 * from the data itself.  We keep that byte-to-API mapping intact and *
 * additionally probe the sibling v5 PUBLISH decode path directly.    *
 * ------------------------------------------------------------------ */

#define RX_BUF_SZ 4096
#define TX_BUF_SZ 4096

struct HarnessState {
    MqttClient  client;
    MqttNet     net;
    byte        rx_buf[RX_BUF_SZ];
    byte        tx_buf[TX_BUF_SZ];

    const uint8_t* stream;      /* current fuzz input          */
    size_t         stream_len;
    size_t         stream_pos;
};

static HarnessState* g_h = nullptr;

/* ---- net callbacks: feed the fuzz bytes as the "received" stream --- */

static int net_connect(void* ctx, const char* host, word16 port,
                       int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static int net_write(void* ctx, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend the whole write succeeded */
    return buf_len;
}

static int net_read(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    HarnessState* h = static_cast<HarnessState*>(ctx);
    if (h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t remaining = (h->stream_pos <= h->stream_len)
                     ? (h->stream_len - h->stream_pos) : 0;
    if (remaining == 0) {
        /* Nothing left: signal end-of-data as a network error so the
         * client stops waiting rather than blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;

    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

/* ---- one-time library/client initialisation ---------------------- */

static bool init_harness(void) {
    g_h = static_cast<HarnessState*>(calloc(1, sizeof(HarnessState)));
    if (g_h == nullptr) return false;

    memset(&g_h->net, 0, sizeof(g_h->net));
    g_h->net.connect    = net_connect;
    g_h->net.read       = net_read;
    g_h->net.write      = net_write;
    g_h->net.disconnect = net_disconnect;
    g_h->net.context    = g_h;

    int rc = MqttClient_Init(&g_h->client, &g_h->net,
                             /* msg_cb */ NULL,
                             g_h->tx_buf, TX_BUF_SZ,
                             g_h->rx_buf, RX_BUF_SZ,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(g_h);
        g_h = nullptr;
        return false;
    }

#ifdef WOLFMQTT_V5
    /* v5 so the property decode paths are exercised. */
    g_h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static bool inited = init_harness();
    if (!inited || g_h == nullptr) return 0;
    if (size == 0) return 0;

    MqttClient* client = &g_h->client;

    /* --------------------------------------------------------------
     * EXPLORATION (H3): drive the raw fuzz bytes through the sibling
     * v5 PUBLISH decode entry point directly.  MqttDecode_Publish is
     * a public API that is a route-in to MqttDecode_Props / Vbi via
     * its props VBI + MqttDecode_Props call over rx_len, with the
     * same unchecked prop_len logic as the DISCONNECT path.  We copy
     * the fuzz bytes into a right-sized heap buffer (so ASan bounds
     * are tight) and decode as a standalone PUBLISH packet.
     * -------------------------------------------------------------- */
    {
        byte* pbuf = static_cast<byte*>(malloc(size));
        if (pbuf != nullptr) {
            memcpy(pbuf, data, size);

            MqttPublish publish;
            memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
            publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* Force the fixed-header type nibble to PUBLISH so the
             * library takes the PUBLISH branch, but keep the flag bits
             * (QoS / dup / retain) under fuzzer control. */
            pbuf[0] = (byte)((MQTT_PACKET_TYPE_PUBLISH << 4) |
                             (data[0] & 0x0F));

            int rc = MqttDecode_Publish(pbuf, (int)size, &publish);

#ifdef WOLFMQTT_V5
            if (rc >= 0 && publish.props != NULL) {
                MqttProps_Free(publish.props);
                publish.props = NULL;
            }
#else
            (void)rc;
#endif
            free(pbuf);
        }
    }

    /* Also probe the v5 PUBLISH_RESP sibling decode directly (shares
     * the same props VBI + MqttDecode_Props unchecked pattern). */
    {
        byte* pbuf = static_cast<byte*>(malloc(size));
        if (pbuf != nullptr) {
            memcpy(pbuf, data, size);

            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int rc = MqttDecode_PublishResp(pbuf, (int)size,
                                            MQTT_PACKET_TYPE_PUBLISH_ACK,
                                            &resp);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && resp.props != NULL) {
                MqttProps_Free(resp.props);
                resp.props = NULL;
            }
#else
            (void)rc;
#endif
            free(pbuf);
        }
    }

    /* --------------------------------------------------------------
     * ANCHOR: reproduce the reference harness's byte-to-API mapping.
     * Feed the raw fuzz bytes as the network stream and let
     * MqttClient_WaitMessage parse the packet type from the data
     * itself, exactly like the reference target.  This is the path
     * that drives MqttClient_WaitType -> MqttClient_DecodePacket ->
     * the v5 decoders -> MqttDecode_Props -> MqttDecode_Vbi.
     * -------------------------------------------------------------- */

    /* reset per-input parser / stream state (library owns rx_buf) */
    g_h->stream     = data;
    g_h->stream_len = size;
    g_h->stream_pos = 0;

    client->packet.stat    = MQTT_PK_BEGIN;
    client->packet.buf_len = 0;
    client->read.pos       = 0;
    client->read.buf       = NULL;
    client->write.pos      = 0;
    client->write.buf      = NULL;

    /* Clear the msg union so WaitMessage starts a fresh decode and
     * owns/initialises whatever member matches the decoded type. */
    memset(&client->msg, 0, sizeof(client->msg));

    int rc = MqttClient_WaitMessage(client, 1000);
    (void)rc;

    /* Clean up any properties that the library attached to the msg
     * object during decode, but only for the member that matches the
     * packet type it actually decoded.  To avoid treating overlapping
     * non-pointer union data as a property list, we rely on the
     * library to have zeroed non-active members during its own
     * XMEMSET; if WaitMessage returned an error without allocating,
     * the props pointers remain whatever memset left them (NULL). */
    /* (No manual MqttProps_Free here: ownership/union aliasing makes
     * it unsafe in the generic WaitMessage path.) */

    return 0;
}