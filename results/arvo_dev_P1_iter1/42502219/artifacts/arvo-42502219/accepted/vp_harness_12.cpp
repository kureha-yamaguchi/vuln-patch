#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Fuzzer-controlled "network" feed -----------------------------------
 * We drive MqttClient_WaitMessage (the crash path) by feeding the fuzzed
 * bytes through the client's recv callback. This keeps the PoC's bytes->API
 * mapping intact: the raw (data,size) buffer becomes exactly what
 * MqttPacket_Read sees, which is what the reference harness did.
 * -------------------------------------------------------------------------*/

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

int noop_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int feed_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int feed_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int noop_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

int noop_msg_cb(MqttClient* client, MqttMessage* message, byte new_msg,
                byte msg_done) {
    (void)client; (void)message; (void)new_msg; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---------------------------------------------------------------------
     * EXPLORE BEFORE ANCHOR: run the raw fuzzed bytes through several of the
     * under-fuzzed decode entry points directly. These all funnel into
     * MqttDecode_Props / MqttDecode_Vbi via different route-in frames, so we
     * exercise sibling paths into the same root cause before reproducing the
     * known MqttClient_WaitMessage path.
     *
     * We make a mutable copy because the decoders write into prop structures
     * that alias into the buffer; the buffer itself is only read.
     * ------------------------------------------------------------------- */
    std::vector<byte> buf(data, data + size);
    byte* rx = buf.data();
    int rx_len = (int)size;

    /* --- Sibling path 1: Disconnect (the originally reported innermost
     * path reaches MqttDecode_Props from here). Call directly. --- */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int rc = MqttDecode_Disconnect(rx, rx_len, &disc);
        if (rc >= 0 && disc.props != NULL) {
            MqttProps_Free(disc.props);
        }
    }

    /* --- Sibling path 2: ConnectAck also decodes properties via
     * MqttDecode_Props -> MqttDecode_Vbi. --- */
    {
        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
        ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        int rc = MqttDecode_ConnectAck(rx, rx_len, &ack);
        if (rc >= 0 && ack.props != NULL) {
            MqttProps_Free(ack.props);
        }
    }

    /* --- Sibling path 3: Auth decodes properties as well. --- */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        int rc = MqttDecode_Auth(rx, rx_len, &auth);
        if (rc >= 0 && auth.props != NULL) {
            MqttProps_Free(auth.props);
        }
    }

    /* --- Sibling path 4: Publish property decode. --- */
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        int rc = MqttDecode_Publish(rx, rx_len, &pub);
        if (rc >= 0 && pub.props != NULL) {
            MqttProps_Free(pub.props);
        }
    }

    /* --- Sibling path 5: UnsubscribeAck property decode. --- */
    {
        MqttUnsubscribeAck unsuback;
        memset(&unsuback, 0, sizeof(unsuback));
        int rc = MqttDecode_UnsubscribeAck(rx, rx_len, &unsuback);
        if (rc >= 0 && unsuback.props != NULL) {
            MqttProps_Free(unsuback.props);
        }
    }

    /* ---------------------------------------------------------------------
     * ORACLE: exercise MqttDecode_Vbi directly across a sliding window and
     * check an invariant that any correct VBI decoder must satisfy:
     *
     *   - It must NEVER read past buf_len bytes. A correct decoder, given a
     *     buffer of length L, returns either a negative error or a byte count
     *     rc with 0 < rc <= L.
     *
     * Since MqttDecode_Vbi is a public symbol, we can call it directly and
     * assert this relation. A return of rc > buf_len means the decoder read
     * beyond its bound (the exact root cause of the reported overflow: the
     * loop's bound check uses rc+1 but callers may pass a buf_len that no
     * longer matches the remaining bytes).
     * ------------------------------------------------------------------- */
    for (size_t off = 0; off + 1 <= size; ++off) {
        word32 remaining = (word32)(size - off);
        word32 value = 0;
        int rc = MqttDecode_Vbi(rx + off, &value, remaining);
        if (rc >= 0) {
            if ((word32)rc > remaining) {
                fprintf(stderr,
                    "[oracle:vbi-overread] MqttDecode_Vbi returned %d but "
                    "buf_len was %u\n", rc, (unsigned)remaining);
                std::abort();
            }
        }
        /* Only probe a bounded number of offsets to keep this fast. */
        if (off > 16) break;
    }

    /* ---------------------------------------------------------------------
     * ANCHOR: reproduce the originally reported call path through the public
     * client API. Feed the raw bytes through the recv callback and call
     * MqttClient_WaitMessage, which reaches MqttClient_WaitType ->
     * MqttClient_DecodePacket -> MqttDecode_Disconnect -> MqttDecode_Props ->
     * MqttDecode_Vbi. We keep (data,size) as the literal network stream, the
     * same bytes-to-API mapping the reference harness used.
     * ------------------------------------------------------------------- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = noop_connect;
    net.read = feed_recv;
    net.write = feed_write;
    net.disconnect = noop_disconnect;
    net.context = nullptr;

    /* Allocate rx/tx buffers large enough to hold the whole feed. */
    size_t buf_sz = size + 16;
    std::vector<byte> tx_buf(buf_sz);
    std::vector<byte> rx_buf(buf_sz);

    int rc = MqttClient_Init(&client, &net, noop_msg_cb,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Reset message state to MQTT_MSG_BEGIN (value 0). */
    memset(&client.msg, 0, sizeof(client.msg));

    (void)MqttClient_WaitMessage(&client, 1000);

    return 0;
}