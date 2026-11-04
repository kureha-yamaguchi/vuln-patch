#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- Global feed state: the fuzz bytes are delivered to the library's
//      recv callback exactly as the reference harness does (raw socket stream).
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static int fz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_pos >= g_size) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    int n = buf_len;
    size_t avail = g_size - g_pos;
    if ((size_t)n > avail) n = (int)avail;
    memcpy(buf, g_data + g_pos, (size_t)n);
    g_pos += (size_t)n;
    return n;
}

static int fz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole buffer was written */
    return buf_len;
}

static int fz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

// Persistent library objects (initialised once).
static bool           g_init = false;
static MqttClient     g_client;
static MqttNet        g_net;
static byte*          g_tx_buf = nullptr;
static byte*          g_rx_buf = nullptr;
static const int      TX_SIZE = 1024;
static const int      RX_SIZE = 1024;

static bool EnsureInit(void) {
    if (g_init) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (!g_tx_buf || !g_rx_buf) return false;

    g_net.connect = fz_connect;
    g_net.read = fz_recv;
    g_net.write = fz_write;
    g_net.disconnect = fz_disconnect;
    g_net.context = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    /* Take the MQTT v5 property path. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
    return true;
}

/* Reset the per-message parse state so each input starts clean. */
static void ResetMsgState(void) {
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.buf_len = 0;
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.read.pos = 0;
    g_client.read.len = 0;
    g_client.write.pos = 0;
    g_client.write.len = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    if (!EnsureInit()) return 0;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---------------------------------------------------------------
     * ROUTE 1 (new): drive the SAME fuzz bytes through MqttClient_Auth,
     * which waits for an AUTH (0xF0) packet. This reaches MqttDecode_Auth
     * -> MqttDecode_Props -> MqttDecode_Vbi via a public entry point the
     * other harnesses do not use. We force the first fixed-header byte to
     * the AUTH packet type (0xF0) so the library's reader takes that
     * branch, splicing the remaining fuzz bytes into the AUTH payload
     * (remaining-length VBI, reason code, property-length VBI, props).
     * --------------------------------------------------------------- */
    {
        /* Build an AUTH-shaped stream: 0xF0 fixed header + fuzzed body. */
        size_t blen = size;
        if (blen > (size_t)(RX_SIZE)) blen = (size_t)RX_SIZE;
        uint8_t* stream = (uint8_t*)malloc(blen);
        if (stream) {
            memcpy(stream, data, blen);
            stream[0] = (uint8_t)MQTT_PACKET_TYPE_AUTH << 4; /* 0xF0 */

            g_data = stream;
            g_size = blen;
            g_pos  = 0;

            ResetMsgState();

            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
            auth.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* MqttClient_Auth sends then waits for an AUTH packet, which
             * our recv feeds from the fuzzed stream. */
            (void)MqttClient_Auth(&g_client, &auth);

#ifdef WOLFMQTT_V5
            if (auth.props != NULL) {
                MqttProps_Free(auth.props);
                auth.props = NULL;
            }
#endif
            free(stream);
        }
    }

    /* ---------------------------------------------------------------
     * ANCHOR: feed the raw fuzz bytes verbatim through the same path the
     * reference harness uses so the recorded PoC still triggers. The PoC
     * bytes are the raw socket stream delivered to MqttPacket_Read via the
     * recv callback, decoded by MqttClient_WaitMessage.
     * --------------------------------------------------------------- */
    {
        g_data = data;
        g_size = size;
        g_pos  = 0;

        ResetMsgState();

        (void)MqttClient_WaitMessage(&g_client, 1000);

#ifdef WOLFMQTT_V5
        /* Free any props the decode allocated into the message union. */
        if (g_client.msg.disconnect.props != NULL) {
            MqttProps_Free(g_client.msg.disconnect.props);
            g_client.msg.disconnect.props = NULL;
        }
#endif
    }

    return 0;
}