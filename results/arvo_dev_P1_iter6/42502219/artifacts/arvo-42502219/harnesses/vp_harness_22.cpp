#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ */
/* Static client + in-memory "network" feeding fuzzed bytes as RX     */
/* ------------------------------------------------------------------ */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

FuzzCtx       g_ctx;
MqttClient    g_client;
MqttNet       g_net;
bool          g_inited = false;

const int  RX_BUF_LEN = 1024;
const int  TX_BUF_LEN = 1024;
uint8_t*   g_rx_buf = nullptr;
uint8_t*   g_tx_buf = nullptr;

/* Message property callback not needed; keep minimal */

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzCtx* c = &g_ctx;
    if (buf_len <= 0) return 0;
    size_t avail = (c->pos < c->size) ? (c->size - c->pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so WaitType stops rather than spins */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > avail) n = (int)avail;
    memcpy(buf, c->data + c->pos, (size_t)n);
    c->pos += (size_t)n;
    return n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything is written successfully, discard TX. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

bool ensure_init() {
    if (g_inited) return true;

    g_rx_buf = (uint8_t*)malloc(RX_BUF_LEN);
    g_tx_buf = (uint8_t*)malloc(TX_BUF_LEN);
    if (!g_rx_buf || !g_tx_buf) return false;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = net_connect;
    g_net.read       = net_recv;
    g_net.write      = net_write;
    g_net.disconnect = net_disconnect;
    g_net.context    = &g_ctx;

    memset(&g_client, 0, sizeof(g_client));

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, TX_BUF_LEN,
                             g_rx_buf, RX_BUF_LEN,
                             1000 /*cmd timeout ms*/);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding path is taken */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

} /* namespace */

/* ------------------------------------------------------------------ */
/* Build a 0xE0 DISCONNECT frame whose remaining-length VBI is carved */
/* directly from the fuzz input (unclamped), then splice fuzz bytes   */
/* into reason-code / property-length / property body.                 */
/* ------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!ensure_init()) return 0;
    if (size < 4) return 0;

    /*
     * Layout we carve from fuzz input:
     *   byte[0]      : remaining-length low 7 bits + continuation control
     *   byte[1]      : remaining-length second VBI byte (controls inflation)
     *   remaining    : reason code, property-length VBI, property bytes
     *
     * We construct the on-wire DISCONNECT container in the harness so the
     * library starts inside the v5 DISCONNECT branch, and let the fuzzer
     * own the remaining-length field (which H7 targets: remain_len that
     * claims more bytes than were actually received).
     */

    std::vector<uint8_t> frame;
    frame.reserve(size + 8);

    /* Fixed-header type byte: DISCONNECT */
    frame.push_back(MQTT_PACKET_TYPE_DISCONNECT << 4); /* 0xE0 */

    /* Remaining-length VBI: taken straight from fuzz bytes (unclamped).
     * Use up to 2 VBI bytes so the fuzzer can make remain_len far larger
     * than the number of payload bytes we actually supply. */
    uint8_t rl0 = data[0];
    uint8_t rl1 = data[1];
    /* Encode a 2-byte VBI: first byte must have continuation bit set to
     * include the second byte. We force a well-formed 2-byte VBI but let
     * the magnitude be fuzzer-chosen. */
    frame.push_back((uint8_t)(rl0 | 0x80));          /* continuation set */
    frame.push_back((uint8_t)(rl1 & 0x7F));          /* terminating byte */

    /* Payload: reason code + property-length VBI + property bytes.
     * Take from remaining fuzz bytes verbatim so mutations explore the
     * property matrix (BYTE/SHORT/INT/STRING/BINARY/VAR_INT/PAIR). */
    for (size_t i = 2; i < size; i++) {
        frame.push_back(data[i]);
    }

    /* Ensure at least a couple payload bytes exist so the DISCONNECT
     * variable header (reason code + props-len VBI) is reachable. */
    if (frame.size() < 6) {
        while (frame.size() < 6) frame.push_back(0x00);
    }

    /* Feed this frame as the network RX stream. */
    g_ctx.data = frame.data();
    g_ctx.size = frame.size();
    g_ctx.pos  = 0;

    /* Reset per-call client packet/message state so we always start a
     * fresh read without carrying stale partial-packet state. */
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos      = 0;
    g_client.read.total    = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /*
     * NEW ROUTE (H7): reach MqttClient_WaitType -> MqttClient_DecodePacket
     * -> MqttDecode_Disconnect through MqttClient_Publish_ex, a public
     * entry point not exercised by earlier harnesses. Publish_ex drives
     * the write then waits for the broker's reply (our DISCONNECT frame),
     * decoding it along the same path as WaitMessage but via a different
     * caller of WaitType.
     */
    MqttPublish pub;
    memset(&pub, 0, sizeof(pub));
    static const char topic[] = "t";
    pub.topic_name     = topic;
    pub.topic_name_len = (word16)(sizeof(topic) - 1);
    pub.qos            = MQTT_QOS_1;      /* QoS1 -> expects a response */
    pub.packet_id      = 1;
    pub.total_len      = 0;
    pub.buffer         = nullptr;
    pub.buffer_len     = 0;
#ifdef WOLFMQTT_V5
    pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttClient_Publish_ex(&g_client, &pub, nullptr);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Free any properties the decode path may have attached to avoid
     * leaks; the library owns rx_buf/tx_buf so we never free those. */
    if (pub.props) {
        MqttProps_Free(pub.props);
        pub.props = nullptr;
    }
    if (g_client.msg.disconnect.props) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = nullptr;
    }
#endif

    /* ---------------------------------------------------------------- *
     * ORACLE (H7-specific): MqttDecode_Disconnect returns
     *   header_len + remain_len
     * computed from the WIRE remaining-length. A correct implementation
     * must never report a decoded packet length that exceeds the number
     * of bytes actually present in the receive buffer. If remain_len was
     * trusted blindly (the root cause), the reported length can exceed
     * the real frame size. Re-run the leaf decode on the exact buffer
     * and check that relation directly.
     * ---------------------------------------------------------------- */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int dl = MqttDecode_Disconnect(frame.data(), (int)frame.size(), &disc);
#ifdef WOLFMQTT_V5
        if (disc.props) {
            MqttProps_Free(disc.props);
            disc.props = nullptr;
        }
#endif
        if (dl > 0 && dl > (int)frame.size()) {
            fprintf(stderr,
                "[oracle:disconnect-len] decoded length %d exceeds buffer %zu "
                "(remain_len trusted beyond received bytes)\n",
                dl, frame.size());
            std::abort();
        }
    }

    return 0;
}