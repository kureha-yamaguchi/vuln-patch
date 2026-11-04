#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#define RXBUF_SIZE 4096
#define TXBUF_SIZE 4096

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       rx_buf[RXBUF_SIZE];
    byte       tx_buf[TXBUF_SIZE];

    // recv-stream state (the fuzz data is the incoming byte stream)
    const uint8_t* stream;
    size_t         stream_len;
    size_t         stream_pos;
};

static Harness g_h;
static bool    g_inited = false;

static int my_connect(void* context, const char* host, word16 port,
                      int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    if (h->stream_pos >= h->stream_len) {
        /* No more data: signal error so WaitType stops rather than looping */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t avail = h->stream_len - h->stream_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

static int my_write(void* context, const byte* buf, int buf_len,
                    int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void msg_cb(MqttClient* client, MqttMessage* message,
                   byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
}

static bool ensure_init() {
    if (g_inited) return true;

    memset(&g_h, 0, sizeof(g_h));

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = my_connect;
    g_h.net.read       = my_recv;
    g_h.net.write      = my_write;
    g_h.net.disconnect = my_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, msg_cb,
                             g_h.tx_buf, TXBUF_SIZE,
                             g_h.rx_buf, RXBUF_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_inited = true;
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    if (!ensure_init())
        return 0;

    /* Reset per-input network stream state. The fuzz bytes ARE the
     * incoming packet byte stream, delivered verbatim through the recv
     * callback exactly as the reference harness does (no re-encoding,
     * no length prefix). */
    g_h.stream     = data;
    g_h.stream_len = size;
    g_h.stream_pos = 0;

    /* H3 route: enable MQTT v5 so property decoding runs for PUBLISH,
     * DISCONNECT, PUBACK, CONNACK, SUBACK, AUTH, etc. The packet type
     * nibble (data[0] >> 4) chooses which MqttDecode_* runs, so the
     * fuzzer can steer this toward PUBLISH (0x3x) and friends while the
     * recorded PoC (0x40 = DISCONNECT) still reproduces the anchor. */
#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the message-state machine so each input begins fresh. The
     * MqttObject union's leading MqttMsgStat must be MQTT_MSG_BEGIN so
     * WaitType performs a read+decode rather than resuming a stale
     * payload state. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));

    /* Also reset the low-level packet read bookkeeping so a prior
     * partial read does not bleed into this invocation. */
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.packet.header_len = 0;
    g_h.client.packet.remain_len = 0;

    /* Drive the decode path: Read packet -> DecodePacket -> the right
     * MqttDecode_* (Publish/Disconnect/PublishResp/...) -> MqttDecode_Props
     * -> MqttDecode_Vbi. This is the anchored call; the PoC crashes here. */
    (void)MqttClient_WaitMessage(&g_h.client, 100);

    /* Do NOT free any props here: ownership of the decoded MqttObject
     * union members belongs to the client, and freeing the wrong union
     * member's props pointer is harness misuse. Leave cleanup to the
     * library / next reset. */

    return 0;
}