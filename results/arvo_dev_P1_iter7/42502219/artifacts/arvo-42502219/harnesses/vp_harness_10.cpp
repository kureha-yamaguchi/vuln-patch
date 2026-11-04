#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- recv stream state ---------------------------------------------------- */
namespace {

const uint8_t* g_data = nullptr;
size_t         g_size = 0;
size_t         g_pos  = 0;

int fuzz_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_BAD_ARG;
    if (g_pos >= g_size) {
        /* no more data: signal would-block / error so the client stops */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* pretend the whole buffer was written */
    return buf_len;
}

int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* persistent library objects (initialised once) */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    bool       ready;

    Harness() : tx_buf(nullptr), rx_buf(nullptr),
                tx_len(0), rx_len(0), ready(false) {}
};

Harness* G() {
    static Harness* h = nullptr;
    if (h == nullptr) {
        h = new Harness();

        memset(&h->client, 0, sizeof(h->client));
        memset(&h->net, 0, sizeof(h->net));

        /* Buffer sizes large enough to hold a packet but small enough that
         * an over-large remaining-length can run past the heap allocation,
         * which is the precondition for the Vbi/Props wrap. */
        h->tx_len = 1024;
        h->rx_len = 1024;
        h->tx_buf = (byte*)malloc(h->tx_len);
        h->rx_buf = (byte*)malloc(h->rx_len);
        if (!h->tx_buf || !h->rx_buf) {
            h->ready = false;
            return h;
        }

        h->net.connect    = fuzz_connect;
        h->net.read       = fuzz_recv;
        h->net.write      = fuzz_write;
        h->net.disconnect = fuzz_disconnect;
        h->net.context    = nullptr;

        int rc = MqttClient_Init(&h->client, &h->net,
                                 nullptr /* msg cb */,
                                 h->tx_buf, h->tx_len,
                                 h->rx_buf, h->rx_len,
                                 1000 /* cmd timeout ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            h->ready = false;
            return h;
        }

    #ifdef WOLFMQTT_V5
        h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        h->ready = true;
    }
    return h;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    Harness* h = G();
    if (!h->ready)
        return 0;

    /* Reset per-input stream position. Point the recv callback at the raw
     * fuzz bytes exactly as the reference harness does: (data, size) are fed
     * byte-for-byte to the network read, no length prefix, no re-encoding. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* Reset the client's packet/message state so each input decodes fresh. */
    h->client.msg_init = 0;
    memset(&h->client.msg, 0, sizeof(h->client.msg));
    h->client.packet.stat    = MQTT_PK_BEGIN;
    h->client.packet.buf_len = 0;
    h->client.packet.header_len = 0;
    h->client.packet.remain_len = 0;
#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* -------- ROUTE 1 (anchor): drive the raw PoC bytes through the full
     * client receive path. This reaches MqttClient_WaitMessage ->
     * WaitMessage_ex -> WaitType -> DecodePacket -> the per-type decoder
     * (DISCONNECT for the recorded PoC, PUBLISH / PUBACK / ... for mutations),
     * exactly matching the reference harness's byte-to-API mapping. */
    MqttClient_WaitMessage(&h->client, 1000);

    /* After WaitMessage, the library owns whatever props it allocated inside
     * client->msg for the decoded type. Do NOT free union members here: the
     * decoded type is unknown and freeing the wrong member walks garbage.
     * We instead clear the union before the next input (above) and let the
     * one-time allocations leak harmlessly inside the sandbox. */

    /* -------- ROUTE 2 (exploration, H3): directly exercise MqttDecode_Publish
     * on the same raw bytes, overriding the fixed-header type nibble to
     * PUBLISH so the v5 PUBLISH decode path (topic, packet id, props VBI,
     * MqttDecode_Props over an unchecked rx_len) is driven even when the
     * PoC / mutation carried a different packet type. This opens a route the
     * generic WaitMessage dispatch does not take for the DISCONNECT PoC. */
    if (size >= 2) {
        /* copy the raw bytes into the client's rx buffer, which is the heap
         * allocation that the Vbi wrap would overrun */
        size_t n = size;
        if (n > (size_t)h->rx_len) n = (size_t)h->rx_len;
        memcpy(h->rx_buf, data, n);

        /* Force PUBLISH packet type in the fixed-header type/flags byte while
         * preserving the low flag bits (QoS / retain / dup) from the fuzz
         * input, so the fuzzer still owns the QoS branch selection. */
        byte flags = h->rx_buf[0] & 0x0F;
        h->rx_buf[0] = (byte)(((byte)MQTT_PACKET_TYPE_PUBLISH << 4) | flags);

        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));
    #ifdef WOLFMQTT_V5
        publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif

        int rc = MqttDecode_Publish(h->rx_buf, (int)n, &publish);

    #ifdef WOLFMQTT_V5
        /* publish.props is owned by us here (local MqttPublish); free only if
         * the decode succeeded and actually populated it. */
        if (rc >= 0 && publish.props != nullptr) {
            MqttProps_Free(publish.props);
            publish.props = nullptr;
        }
    #else
        (void)rc;
    #endif
    }

    /* -------- ROUTE 3 (exploration): drive the same bytes through
     * MqttDecode_PublishResp (PUBACK/PUBREC/PUBREL/PUBCOMP) which also calls
     * a props VBI + MqttDecode_Props with an unchecked rx_len (sibling H1),
     * a distinct innermost path into the same Vbi/Props region. */
    if (size >= 2) {
        size_t n = size;
        if (n > (size_t)h->rx_len) n = (size_t)h->rx_len;
        memcpy(h->rx_buf, data, n);

        byte flags = h->rx_buf[0] & 0x0F;
        h->rx_buf[0] = (byte)(((byte)MQTT_PACKET_TYPE_PUBLISH_ACK << 4) | flags);

        MqttPublishResp resp;
        memset(&resp, 0, sizeof(resp));
    #ifdef WOLFMQTT_V5
        resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif

        int rc = MqttDecode_PublishResp(h->rx_buf, (int)n,
                                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);

    #ifdef WOLFMQTT_V5
        if (rc >= 0 && resp.props != nullptr) {
            MqttProps_Free(resp.props);
            resp.props = nullptr;
        }
    #else
        (void)rc;
    #endif
    }

    return 0;
}