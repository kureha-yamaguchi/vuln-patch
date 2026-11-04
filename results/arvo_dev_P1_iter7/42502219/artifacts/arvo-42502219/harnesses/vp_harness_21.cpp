#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global stream state fed to the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t         g_size = 0;
static size_t         g_pos  = 0;

static int fuzz_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    if (g_pos >= g_size) {
        /* no more data: signal error so the client stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client setup ---- */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf = nullptr;
    byte*      rx_buf = nullptr;
    int        tx_len = 0;
    int        rx_len = 0;
    bool       ok = false;

    Harness() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_len = 1024;
        rx_len = 1024;
        tx_buf = (byte*)malloc(tx_len);
        rx_buf = (byte*)malloc(rx_len);
        if (!tx_buf || !rx_buf) return;

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf, tx_len, rx_buf, rx_len, 1000);
        if (rc != MQTT_CODE_SUCCESS) return;

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

static Harness* g_h = nullptr;

/* Build a v5 PUBLISH container from fuzz bytes and decode it directly.
 * This opens the H3 route (MqttDecode_Publish) that the anchor path does
 * not take, feeding the same underlying prop_len/length assumption.      */
static void explore_publish(const uint8_t* data, size_t size) {
    if (size < 2) return;

    /* QoS bits controlled by the fuzzer (bits 1-2 of flags) */
    byte qos = (byte)(data[0] & 0x03);
    if (qos > 2) qos = 2;
    byte flags = (byte)((qos << 1) & 0x06);

    /* Assemble: [type|flags][remain_len VBI][body...] where body is the
     * raw fuzz payload. We cap remain_len to the actual body bytes to make
     * a well-formed-ish header, but leave the body entirely fuzzer-owned
     * so overlong STRING/BINARY property lengths inside it are exercised. */
    const size_t body_off = 1;              /* skip the flags byte we consumed */
    const size_t body_len = size - body_off;
    const uint8_t* body = data + body_off;

    /* remaining length as a single-byte VBI when it fits */
    size_t total;
    byte pkt[1200];
    size_t p = 0;

    pkt[p++] = (byte)((MQTT_PACKET_TYPE_PUBLISH << 4) | flags);

    /* encode remain_len via library encoder to keep it honest */
    size_t rl = body_len;
    if (rl > sizeof(pkt) - 8) rl = sizeof(pkt) - 8;
    int vl = MqttEncode_Vbi(&pkt[p], (word32)rl);
    if (vl < 0) return;
    p += (size_t)vl;

    size_t copy = rl;
    if (copy > sizeof(pkt) - p) copy = sizeof(pkt) - p;
    memcpy(&pkt[p], body, copy);
    p += copy;
    total = p;

    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
    publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttDecode_Publish(pkt, (int)total, &publish);

#ifdef WOLFMQTT_V5
    if (rc >= 0 && publish.props != nullptr) {
        MqttProps_Free(publish.props);
    }
#endif
    (void)rc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (g_h == nullptr) {
        g_h = new Harness();
    }
    if (g_h == nullptr || !g_h->ok) return 0;

    /* ---- EXPLORE first: H3 direct PUBLISH decode route ---- */
    explore_publish(data, size);

    /* ---- ANCHOR: feed raw fuzz bytes as the network stream and let the
     * client read + decode a full packet, exactly as the reference harness
     * does via its recv callback. The PoC (0x40 DISCONNECT ...) reaches
     * MqttClient_WaitMessage -> ... -> MqttDecode_Vbi unchanged. ---- */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* reset per-iteration client state so the read starts fresh */
    g_h->client.msg.publish.stat.read = MQTT_MSG_BEGIN;
    memset(&g_h->client.msg, 0, sizeof(g_h->client.msg));
    g_h->client.packet.buf_len = 0;
    g_h->client.packet.stat = MQTT_PK_BEGIN;

    (void)MqttClient_WaitMessage(&g_h->client, 1000);

    return 0;
}