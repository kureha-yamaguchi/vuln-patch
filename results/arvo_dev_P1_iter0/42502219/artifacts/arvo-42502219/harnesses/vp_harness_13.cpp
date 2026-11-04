#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally reported in
 * MqttDecode_Vbi, reached via:
 *   MqttClient_WaitMessage -> ... -> MqttClient_DecodePacket
 *       -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * The reference harness drove the generic client loop.  We drive the exact
 * crash chain: install a net layer that feeds the fuzz bytes verbatim into
 * client->rx_buf (the same "buffer allocated at Initialize()" that the
 * original PoC overflowed), then call MqttClient_WaitMessage so that
 * MqttClient_WaitType / MqttClient_DecodePacket parse it.
 *
 * ROOT CAUSE being probed: the decode routines trust length / property-length
 * fields and read past the end of a bounded receive buffer.  MqttDecode_Vbi
 * only guards against running off its own supplied buf_len; callers (Props,
 * Disconnect, Publish, ConnectAck, ...) pass buf_len / prop_len values that
 * can be inconsistent with what remains in the buffer, so a Vbi call on an
 * advanced pointer reads out of bounds.  Siblings: any packet type whose
 * decode path reaches MqttDecode_Vbi/MqttDecode_Props the same way.
 *
 * The (data,size) bytes are passed verbatim as the wire packet, exactly as
 * the reference target feeds bytes to the client -> the recorded PoC remains
 * a valid seed.
 */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedCtx* c = static_cast<FeedCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remain = (c->off < c->size) ? (c->size - c->off) : 0;
    if (remain == 0) {
        /* No more data: signal error so the client loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal fixed header to do anything meaningful. */
    if (size < 2)
        return 0;

    /* Allocate a receive/transmit buffer the same way the real client does:
     * a bounded heap allocation that the decode routines must not exceed. */
    const int kBufLen = 1024;

    std::vector<byte> tx_buf(kBufLen, 0);
    std::vector<byte> rx_buf(kBufLen, 0);

    MqttClient client;
    MqttNet net;
    FeedCtx feed;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    feed.data = data;
    feed.size = size;
    feed.off  = 0;

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &feed;

    int rc = MqttClient_Init(&client, &net, /*msg_cb=*/nullptr,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             /*cmd_timeout_ms=*/1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decode paths (MqttDecode_Props -> Vbi) are
     * exercised: these are the frames named in the crash report. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the exact crash chain:
     *   MqttClient_WaitMessage -> MqttClient_WaitMessage_ex
     *     -> MqttClient_WaitType -> MqttPacket_Read (via fuzz_recv)
     *       -> MqttClient_DecodePacket -> MqttDecode_<packet>
     *         -> MqttDecode_Props -> MqttDecode_Vbi
     *
     * The packet type byte (first fuzz byte, from the receive buffer) selects
     * the sibling decode path: DISCONNECT (original), PUBLISH, CONNECT_ACK,
     * SUBSCRIBE_ACK, UNSUBSCRIBE_ACK, PUBLISH_* — all of which funnel into the
     * same property/Vbi length-trusting code. */
    rc = MqttClient_WaitMessage(&client, /*timeout_ms=*/1000);
    (void)rc;

    /* Oracle: after a successful decode of a message carrying properties, the
     * number of bytes consumed must never exceed the buffer that was handed to
     * the decoder.  MqttClient keeps the decoded length in packet.buf_len.
     * If a decode routine reports progress beyond the receive buffer, that is
     * a length-trust violation of the same family as the reported bug even if
     * ASan did not fire (e.g. a partial fix that clamps the read but not the
     * reported consumed length). */
    if (rc > 0 && rc > kBufLen) {
        fprintf(stderr,
                "[oracle:decode-len-exceeds-buffer] decoded len %d > rx buf %d\n",
                rc, kBufLen);
        std::abort();
    }

    /* Re-entrancy sibling probe: feed the remaining bytes (if any) through a
     * second WaitMessage so repeated use of the same client state is also
     * exercised. */
    if (feed.off < feed.size) {
        int rc2 = MqttClient_WaitMessage(&client, 1000);
        if (rc2 > 0 && rc2 > kBufLen) {
            fprintf(stderr,
                    "[oracle:decode-len-exceeds-buffer] (2nd) decoded len %d > rx buf %d\n",
                    rc2, kBufLen);
            std::abort();
        }
    }

    MqttClient_DeInit(&client);
    return 0;
}