#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H1 harness: MqttDecode_Props nested MqttDecode_Vbi (VAR_INT property) overrun.
 *
 * Route-in differs from every accepted harness: instead of driving the generic
 * MqttClient_WaitMessage loop (anchored on the recorded DISCONNECT PoC), this
 * harness drives the fuzz bytes through MqttClient_Auth(). MqttClient_Auth ->
 * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Auth ->
 * MqttDecode_Props, which contains the identical missing per-field bound check
 * and the same nested MqttDecode_Vbi(buf_len - (buf - pbuf)) arithmetic that can
 * already be zero/negative after the identifier VBI consumed the remaining
 * bytes. MqttClient_Auth is in the uncovered list and is a new public entry
 * point not called by any accepted harness.
 *
 * The anchor's bytes-to-API mapping is preserved: the whole (data, size) range
 * is handed to the client's rx buffer verbatim via the recv callback (no length
 * prefix, no re-encoding), exactly as the reference harness feeds MqttPacket_Read.
 * The first byte (packet type) is left under fuzzer control so mutations can
 * reach the AUTH path (0xE0) as well as any other type.
 */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedCtx g_feed;

static int net_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.off;
    if (avail == 0) {
        /* Signal end-of-stream so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int net_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* Pretend all bytes written so encode/send paths succeed. */
    return buf_len;
}

static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal fixed header to get anywhere meaningful. */
    if (size < 2) return 0;

    g_feed.data = data;
    g_feed.size = size;
    g_feed.off  = 0;

    /* rx buffer sized to the fuzz input: this is the allocation whose end the
     * nested VBI read can overrun (mirrors fuzzer.cpp Initialize sizing). */
    const int rx_len = (int)size;
    byte* rx_buf = (byte*)malloc(size ? size : 1);
    const int tx_len = 1024;
    byte* tx_buf = (byte*)malloc(tx_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &g_feed;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_len, rx_buf, rx_len,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding paths are active. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* NEW ROUTE: drive the fuzz bytes through MqttClient_Auth(), which reaches
     * MqttDecode_Auth -> MqttDecode_Props, the H1 sibling site. The rx data is
     * delivered byte-for-byte by net_recv so an AUTH packet (0xE0...) with a
     * crafted props_len and a VAR_INT property identifier whose value spills
     * past the buffer exercises the nested MqttDecode_Vbi overrun. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    rc = MqttClient_Auth(&client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (auth.props != NULL) {
        MqttProps_Free(auth.props);
        auth.props = NULL;
    }
#endif

    /* Second pass on a fresh client over the same bytes via the generic wait
     * loop, so that on a FIXED build (where the AUTH overrun is gone) the
     * remaining DISCONNECT/PUBLISH/ACK property paths are also explored from
     * these mutations. */
    g_feed.off = 0;

    MqttClient client2;
    memset(&client2, 0, sizeof(client2));
    byte* rx_buf2 = (byte*)malloc(size ? size : 1);
    byte* tx_buf2 = (byte*)malloc(tx_len);
    if (rx_buf2 != nullptr && tx_buf2 != nullptr) {
        MqttNet net2 = net;
        rc = MqttClient_Init(&client2, &net2, NULL,
                             tx_buf2, tx_len, rx_buf2, rx_len, 1000);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client2.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            rc = MqttClient_WaitMessage(&client2, 1000);
            (void)rc;
        }
    }
    free(rx_buf2);
    free(tx_buf2);

    free(rx_buf);
    free(tx_buf);
    return 0;
}