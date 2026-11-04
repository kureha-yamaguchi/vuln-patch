#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Feed the fuzzer-controlled recv stream through MqttClient_Publish_ex,
 * which waits for a response via MqttClient_WaitType -> HandlePacket ->
 * DecodePacket. By presenting a PUBLISH packet type nibble on the wire we
 * enter the PUBLISH decode branch (MqttDecode_Publish), the H3 sibling site.
 * The declared topic-length / remaining-length are owned by the fuzzer so a
 * crafted length can overrun client->rx_buf. */

namespace {

struct RecvState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static RecvState g_recv;

/* Network callbacks -------------------------------------------------------- */

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_recv.pos >= g_recv.len) {
        /* Nothing more to give: signal error so the wait loop terminates
         * rather than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_recv.len - g_recv.pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.buf + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so send paths succeed. */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---------------------------------------------------------------------------
 * Persistent library objects, initialised once.
 * ------------------------------------------------------------------------- */

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    bool       ok;

    Harness() : tx_buf(nullptr), rx_buf(nullptr), tx_len(0), rx_len(0),
                ok(false) {}
};

static Harness* g_h = nullptr;

static Harness* get_harness() {
    if (g_h != nullptr) return g_h;

    Harness* h = new Harness();
    memset(&h->client, 0, sizeof(h->client));
    memset(&h->net, 0, sizeof(h->net));

    h->tx_len = 1024;
    h->rx_len = 1024;
    h->tx_buf = (byte*)malloc(h->tx_len);
    h->rx_buf = (byte*)malloc(h->rx_len);
    if (h->tx_buf == nullptr || h->rx_buf == nullptr) {
        h->ok = false;
        g_h = h;
        return g_h;
    }

    h->net.connect    = net_connect;
    h->net.read       = net_recv;
    h->net.write      = net_write;
    h->net.disconnect = net_disconnect;
    h->net.context    = nullptr;

    int rc;
    try {
        rc = MqttClient_Init(&h->client, &h->net, nullptr,
                             h->tx_buf, h->tx_len,
                             h->rx_buf, h->rx_len,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        rc = -1;
    }
    h->ok = (rc == MQTT_CODE_SUCCESS);
    g_h = h;
    return g_h;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    Harness* h = get_harness();
    if (h == nullptr || !h->ok) return 0;

    /* Build the PUBLISH wire container in the harness and splice in fuzz
     * bytes for the length-bearing fields, so the fuzzer starts inside the
     * PUBLISH dialect instead of discovering it.
     *
     * Layout of the recv stream we present:
     *   [0] fixed header: PUBLISH type nibble | flags (fuzzer-chosen flags)
     *   [1..] remaining-length VBI (fuzzer-chosen)
     *   then topic-length (2 bytes, fuzzer-chosen) + topic + (QoS) packet_id
     *   + payload.
     *
     * We hand the whole (data,size) to the recv callback so that the
     * library's own MqttPacket_Read / MqttDecode_Publish parse it. We only
     * force the top type nibble to PUBLISH; every length field is left under
     * fuzzer control (not clamped), which is the whole point for H3. */

    /* Carve a flags nibble from the first byte, but force the type. */
    byte flags = (byte)(data[0] & 0x0F);
    byte first = (byte)((MQTT_PACKET_TYPE_PUBLISH << 4) | flags);

    /* Compose the stream: our forced first byte, then the rest of the fuzz
     * input verbatim (remaining-length VBI + topic-length + payload all come
     * straight from the fuzzer). */
    size_t stream_len = size;
    uint8_t* stream = (uint8_t*)malloc(stream_len);
    if (stream == nullptr) return 0;
    stream[0] = first;
    if (stream_len > 1) {
        memcpy(stream + 1, data + 1, stream_len - 1);
    }

    g_recv.buf = stream;
    g_recv.len = stream_len;
    g_recv.pos = 0;

    /* Reset per-input client state so we start a fresh wait each run. */
    h->client.packet.stat = MQTT_PK_BEGIN;
    h->client.packet.buf_len = 0;
    h->client.read.pos = 0;
    h->client.read.total = 0;
#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    /* Prepare a MqttPublish object as the response container. The incoming
     * PUBLISH is treated by HandlePacket as an inbound publish and decoded
     * into this object. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
    publish.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    publish.protocol_level = h->client.protocol_level;
#endif

    int rc = MQTT_CODE_SUCCESS;
    try {
        /* MqttClient_Publish_ex will encode & "send" the publish, then wait
         * for a response, pulling our crafted PUBLISH-typed bytes through
         * WaitType -> HandlePacket -> DecodePacket -> MqttDecode_Publish. */
        rc = MqttClient_Publish_ex(&h->client, &publish, nullptr);
    } catch (...) {
        free(stream);
        g_recv.buf = nullptr;
        return 0;
    }
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Release any props the decode may have attached to the publish object
     * (library owns the structure fields, we free what it allocated). */
    try {
        if (publish.props != nullptr) {
            MqttClient_PropsFree(publish.props);
            publish.props = nullptr;
        }
    } catch (...) {
        /* ignore */
    }
#endif

    free(stream);
    g_recv.buf = nullptr;
    return 0;
}