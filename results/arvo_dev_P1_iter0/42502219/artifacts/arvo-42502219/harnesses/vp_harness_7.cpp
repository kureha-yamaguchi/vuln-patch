#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed in
 * MqttDecode_Vbi (reached via MqttDecode_Props <- MqttDecode_Disconnect <-
 * MqttClient_DecodePacket <- MqttClient_WaitType <- MqttClient_WaitMessage).
 *
 * Root cause: the decoders trust that lengths carried in the wire data
 * (VBI property length, string/binary length fields, remaining-length) stay
 * inside the actually-received buffer. MqttDecode_Props advances `buf` past
 * the fixed property-length guard and then hands MqttDecode_Vbi a buf_len
 * computed as (buf_len - (buf - pbuf)) which can underflow / go stale once
 * sub-field lengths (string/binary) have over-consumed the buffer. A sibling
 * is ANY packet type whose property-bearing path drives the same under-checked
 * MqttDecode_Vbi / MqttDecode_Props read.
 *
 * We anchor on the PoC bytes-to-API mapping used by the reference harness:
 * the raw input is fed as the bytes a MqttClient would read off the network,
 * and MqttClient_WaitMessage decodes it. We additionally steer the SAME bytes
 * into sibling decode paths (ConnectAck, Publish, SubscribeAck,
 * UnsubscribeAck, Auth, Disconnect) directly, which all route into
 * MqttDecode_Props/MqttDecode_Vbi but via call paths the reported PoC did not.
 */

/* ---- network feed state (single input replayed to the recv callback) ---- */
namespace {
    const uint8_t* g_data = nullptr;
    size_t         g_size = 0;
    size_t         g_off  = 0;
}

static int fuzz_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_BAD_ARG;
    size_t avail = (g_off < g_size) ? (g_size - g_off) : 0;
    if (avail == 0) {
        /* No more bytes: signal timeout/no-data so WaitType unwinds. */
        return 0;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Exercise the direct decoder siblings: every one of these parses wire bytes
 * that may contain a property section reaching MqttDecode_Props / _Vbi. We run
 * them on a private copy of the fuzz bytes so an over-read is on heap memory
 * sized exactly to the input (same allocation shape as the PoC). */
static void drive_direct_decoders(const uint8_t* data, size_t size) {
    if (size == 0) return;

    /* Allocate exactly `size` so any over-read trips ASan at the boundary,
     * mirroring the PoC allocation in Initialize(). */
    byte* rx = (byte*)malloc(size);
    if (!rx) return;
    memcpy(rx, data, size);
    int rx_len = (int)size;

    {
        MqttConnectAck o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_ConnectAck(rx, rx_len, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttPublish o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_Publish(rx, rx_len, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttPublishResp o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_PublishResp(rx, rx_len,
                                        MQTT_PACKET_TYPE_PUBLISH_ACK, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttSubscribeAck o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_SubscribeAck(rx, rx_len, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttUnsubscribeAck o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_UnsubscribeAck(rx, rx_len, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttAuth o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_Auth(rx, rx_len, &o);
        if (rc >= 0 && o.props) MqttProps_Free(o.props);
    }
    memcpy(rx, data, size);
    {
        MqttDisconnect o; memset(&o, 0, sizeof(o));
        int rc = MqttDecode_Disconnect(rx, rx_len, &o);

        /* ----- metamorphic / invariant oracle -----
         * MqttDecode_Disconnect returns header_len + remain_len. For any
         * correct decode of a buffer of rx_len bytes, the number of bytes it
         * claims to have consumed must not exceed the buffer it was given.
         * A fix that merely clamped the inner VBI read but still let the
         * decoder report consuming more than rx_len would be caught here. */
        if (rc >= 0) {
            if (rc > rx_len) {
                fprintf(stderr,
                    "[oracle:disc-consumed-gt-buflen] decode reported %d "
                    "consumed from %d-byte buffer\n", rc, rx_len);
                std::abort();
            }
            if (o.props) MqttProps_Free(o.props);
        }
    }

    free(rx);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    /* ---- Anchor: replay bytes through the full client read/decode path ----
     * This keeps the PoC bytes-to-API mapping: raw input is what the client
     * reads off the socket, then MqttClient_WaitMessage decodes it, routing
     * into MqttClient_WaitType -> MqttClient_DecodePacket -> the per-type
     * decoder -> MqttDecode_Props -> MqttDecode_Vbi. */
    g_data = data;
    g_size = size;
    g_off  = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    /* rx/tx buffers sized to the input so over-reads land at the heap
     * boundary (allocation shape matching the PoC's Initialize()). */
    size_t buf_sz = size;
    byte* rx_buf = (byte*)malloc(buf_sz);
    byte* tx_buf = (byte*)malloc(buf_sz);
    if (rx_buf && tx_buf) {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, (int)buf_sz,
                                 rx_buf, (int)buf_sz,
                                 1000 /* cmd timeout ms */);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* Drive the exact reported crash path. */
            (void)MqttClient_WaitMessage(&client, 1000);
        }
    }
    if (rx_buf) free(rx_buf);
    if (tx_buf) free(tx_buf);

    /* ---- Explore: same bytes into the sibling decoders directly ---- */
    drive_direct_decoders(data, size);

    return 0;
}