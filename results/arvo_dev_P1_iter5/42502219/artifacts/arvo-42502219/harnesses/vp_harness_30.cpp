#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* State for feeding fuzz bytes to the MQTT client's recv callback. */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remaining = (g_state.pos < g_state.size)
                           ? (g_state.size - g_state.pos)
                           : 0;
    if (remaining == 0) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Fixed-size buffers owned for the lifetime of the client. */
static const int kRxBufSize = 4096;
static const int kTxBufSize = 4096;

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       rx_buf[kRxBufSize];
    byte       tx_buf[kTxBufSize];
    bool       inited = false;
};

static Harness g_h;

static bool EnsureInit() {
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = mqtt_connect_cb;
    g_h.net.read       = mqtt_recv_cb;
    g_h.net.write      = mqtt_write_cb;
    g_h.net.disconnect = mqtt_disconnect_cb;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, NULL,
                             g_h.tx_buf, kTxBufSize,
                             g_h.rx_buf, kRxBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    if (!EnsureInit())
        return 0;

    /*
     * ANCHOR: feed the fuzz bytes to the client exactly like the reference
     * harness does -- straight into the recv callback, no re-encoding, no
     * length prefix. MqttClient_WaitMessage -> WaitType -> MqttPacket_Read
     * pulls these bytes into client->rx_buf, then DecodePacket dispatches by
     * the first byte's packet type.
     *
     * The recorded PoC's first byte is 0xE0 (DISCONNECT) which routes into
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi, the H1
     * STRING/BINARY-typed property path.
     */
    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    /* Reset per-input client/packet state so each call starts clean. */
    g_h.client.msg_stat   = MQTT_MSG_BEGIN;
    g_h.client.packet.stat = (MqttPacketStat)0;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos = 0;
    g_h.client.read.len = 0;
    memset(g_h.rx_buf, 0, kRxBufSize);

    /*
     * ROUTE / EXPLORE:
     *
     * The PoC is shaped for a single DISCONNECT. We first drive the SAME
     * bytes through MqttClient_WaitMessage once (the anchored call that
     * reproduces the known route into MqttDecode_Props via DISCONNECT).
     *
     * On a fixed build where that crash is gone, the loop below keeps
     * re-entering WaitMessage, consuming successive packets carved out of
     * the remaining fuzz bytes. Because the first byte of each new packet
     * selects the packet type, mutations can steer later iterations into
     * other Props callers (AUTH, CONNACK, PUBLISH, UNSUBACK, PUBACK...),
     * exercising the same unchecked remaining-buffer assumption on other
     * in-function branches -- new routes that the single-shot reference
     * harness never takes.
     */
    for (int iter = 0; iter < 8; iter++) {
        if (g_state.pos >= g_state.size)
            break;

        /* fresh packet decode state for each WaitMessage call */
        g_h.client.msg_stat    = MQTT_MSG_BEGIN;
        g_h.client.packet.stat = (MqttPacketStat)0;
        g_h.client.packet.buf_len = 0;

        int rc = MqttClient_WaitMessage(&g_h.client, 0);

        /* Free any v5 properties attached during this decode. */
#ifdef WOLFMQTT_V5
        /* MqttObject is a union of decoded packet types; each starts with a
         * stat field but property pointers differ. We conservatively free
         * the props pointer from the disconnect view, which overlaps the
         * union storage for the decoded packet. */
        if (g_h.client.msg.disconnect.props != NULL) {
            MqttProps_Free(g_h.client.msg.disconnect.props);
            g_h.client.msg.disconnect.props = NULL;
        }
#endif

        if (rc < 0) {
            /* decode/network error -> no more useful progress this round */
            break;
        }
        if (rc == 0) {
            /* nothing read */
            break;
        }
    }

    return 0;
}