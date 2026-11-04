#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * This harness opens a NEW ROUTE into MqttDecode_Vbi / MqttDecode_Props
 * via the AUTH decode path (H5): MqttDecode_Auth.
 *
 * Anchor: the reference harness feeds the raw (data,size) bytes into
 * client->rx_buf and calls a WaitType-style decode path.  We keep that
 * byte-to-API mapping exactly: the fuzz bytes become the rx buffer that
 * MqttClient_DecodePacket parses.  Then we additionally drive the SAME
 * bytes directly into MqttDecode_Auth, which no accepted harness calls,
 * so on the fixed build the fuzzer explores the AUTH property path.
 * ------------------------------------------------------------------ */

#define FUZZ_RX_BUF_SZ 1024
#define FUZZ_TX_BUF_SZ 1024

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzCtx g_ctx;

/* Network callbacks: feed the fuzz bytes to the client as if received. */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t remaining = (c->off <= c->size) ? (c->size - c->off) : 0;
    if (remaining == 0) {
        /* No more data: signal network error so reads terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Library message callback (required by MqttClient_Init). */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent, library-owned resources initialised once. */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte g_rx_buf[FUZZ_RX_BUF_SZ];
static byte g_tx_buf[FUZZ_TX_BUF_SZ];

static bool init_once(void) {
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = &g_ctx;

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_msg_cb,
                             g_tx_buf, FUZZ_TX_BUF_SZ,
                             g_rx_buf, FUZZ_RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;
    if (!init_once()) return 0;

    /* ------------------------------------------------------------------ *
     * ROUTE 1 (new): direct MqttDecode_Auth on the raw fuzz bytes.
     *
     * Build an AUTH container in a scratch buffer: fixed-header type 0xF0,
     * then splice the fuzz bytes verbatim into the remaining-length /
     * reason code / props_len / property-data fields.  The fuzzer owns
     * props_len and the property payload entirely, so it can drive the
     * wrapped buf_len into MqttDecode_Vbi via the AUTH property loop.
     *
     * We pass the fuzz bytes as the packet body WITHOUT re-encoding: the
     * first byte becomes the fixed-header byte region and the remainder is
     * the AUTH payload (reason code + props VBI + property bytes), matching
     * the reference harness's "raw bytes -> rx_buf -> decode" mapping.
     * ------------------------------------------------------------------ */
    {
        /* Copy the fuzz bytes into an rx-sized buffer; force the packet
         * type to AUTH so MqttDecode_Auth's fixed-header check passes,
         * but leave every length/reason/props byte under fuzzer control. */
        size_t n = size;
        if (n > FUZZ_RX_BUF_SZ) n = FUZZ_RX_BUF_SZ;

        byte* auth_buf = static_cast<byte*>(malloc(n ? n : 1));
        if (auth_buf != nullptr) {
            memcpy(auth_buf, data, n);
            /* Make the fixed-header type field AUTH (0xF0) so we reach the
             * AUTH-specific decode branch; everything else stays fuzzed. */
            auth_buf[0] = MQTT_PACKET_TYPE_AUTH << 4;

            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));

            int rc = MqttDecode_Auth(auth_buf, (int)n, &auth);

#ifdef WOLFMQTT_V5
            if (rc >= 0 && auth.props != NULL) {
                MqttProps_Free(auth.props);
            }
#endif
            (void)rc;
            free(auth_buf);
        }
    }

    /* ------------------------------------------------------------------ *
     * ROUTE 2 (anchor): feed the SAME raw bytes through the client recv
     * path exactly as the reference harness does -- the recorded PoC is a
     * DISCONNECT (0x40... in the PoC's first bytes) and this reproduces
     * the anchored decode-through-WaitMessage route so the seed stays
     * valid for this harness.
     * ------------------------------------------------------------------ */
    {
        g_ctx.data = data;
        g_ctx.size = size;
        g_ctx.off  = 0;

        /* reset client message/packet state so each input starts clean */
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        g_client.packet.stat = MQTT_PK_BEGIN;
        g_client.msg.stat = MQTT_MSG_BEGIN;

        int rc = MqttClient_WaitMessage(&g_client, 100 /* timeout_ms */);
        (void)rc;
    }

    return 0;
}