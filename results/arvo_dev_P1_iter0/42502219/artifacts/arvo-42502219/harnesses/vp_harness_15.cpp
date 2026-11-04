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
 * MqttDecode_Vbi, reached through MqttClient_WaitMessage -> ... ->
 * MqttClient_DecodePacket -> MqttDecode_Disconnect -> MqttDecode_Props ->
 * MqttDecode_Vbi.
 *
 * Root cause: MqttDecode_Props / MqttDecode_Disconnect trust a length
 * (props_len / remain_len) and walk `buf` forward on the strength of those
 * lengths, while MqttDecode_Vbi and the various MqttDecode_* helpers read
 * past the end of the real rx buffer when the declared length exceeds what
 * is actually present.  The fix (if any) did not harden MqttDecode_Vbi.
 *
 * Strategy:
 *   - ANCHOR: feed the raw fuzzed bytes into client->rx_buf exactly like the
 *     reference harness does (via the net recv callback) and then drive the
 *     client through MqttClient_WaitMessage, which re-enters the exact crash
 *     call chain. The recorded PoC maps straight onto this path.
 *   - EXPLORE: additionally hand the same bytes directly to the sibling
 *     public decode entry points (Publish, ConnectAck, SubscribeAck,
 *     UnsubscribeAck, PublishResp, Auth) which all route into
 *     MqttDecode_Props -> MqttDecode_Vbi via different packet shapes.
 */

/* ---- Fed-input buffer consumed by the recv callback --------------------- */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t         size;
    size_t         off;
};

FeedState g_feed;

int my_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
               int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* /*ctx*/, byte* buf, int buf_len, int /*timeout_ms*/) {
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_feed.off <= g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (remain == 0) {
        /* Nothing left: signal error so the client stops looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

int my_write(void* /*ctx*/, const byte* /*buf*/, int buf_len,
             int /*timeout_ms*/) {
    /* Pretend everything was written. */
    return buf_len;
}

int my_disconnect(void* /*ctx*/) {
    return MQTT_CODE_SUCCESS;
}

/* Drive the exact crash call chain: MqttClient_WaitMessage. */
void run_wait_path(const uint8_t* data, size_t size) {
    MqttClient client;
    MqttNet    net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = my_connect;
    net.read       = my_recv;
    net.write      = my_write;
    net.disconnect = my_disconnect;
    net.context    = nullptr;

    /* Allocate rx/tx buffers sized like the reference harness does: large
     * enough that MqttPacket_Read assembles our fed bytes into rx_buf and the
     * decoders then walk them. */
    const int bufSize = 1024;
    std::vector<byte> tx_buf(bufSize, 0);
    std::vector<byte> rx_buf(bufSize, 0);

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf.data(), bufSize,
                             rx_buf.data(), bufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return;

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_feed.data = data;
    g_feed.size = size;
    g_feed.off  = 0;

    /* This re-enters MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     * MqttClient_DecodePacket -> MqttDecode_Disconnect (and siblings) ->
     * MqttDecode_Props -> MqttDecode_Vbi, which is the recorded crash path. */
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);
}

/* Directly exercise the sibling decoder entry points that also feed
 * MqttDecode_Props/MqttDecode_Vbi, using a freshly copied heap buffer so
 * ASan can catch any over-read past the real bounds. */
void run_direct_decoders(const uint8_t* data, size_t size) {
    if (size == 0) return;

    /* Heap-allocate an exact-sized copy so reads beyond `size` are detected. */
    byte* buf = (byte*)malloc(size);
    if (buf == nullptr) return;
    memcpy(buf, data, size);
    const int len = (int)size;

    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        (void)MqttDecode_Disconnect(buf, len, &disc);
    #ifdef WOLFMQTT_V5
        if (disc.props) MqttProps_Free(disc.props);
    #endif
    }
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
    #ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttDecode_Publish(buf, len, &pub);
    #ifdef WOLFMQTT_V5
        if (pub.props) MqttProps_Free(pub.props);
    #endif
    }
    {
        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
    #ifdef WOLFMQTT_V5
        ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttDecode_ConnectAck(buf, len, &ack);
    #ifdef WOLFMQTT_V5
        if (ack.props) MqttProps_Free(ack.props);
    #endif
    }
    {
        MqttSubscribeAck sack;
        memset(&sack, 0, sizeof(sack));
    #ifdef WOLFMQTT_V5
        sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttDecode_SubscribeAck(buf, len, &sack);
    #ifdef WOLFMQTT_V5
        if (sack.props) MqttProps_Free(sack.props);
    #endif
    }
    {
        MqttUnsubscribeAck uack;
        memset(&uack, 0, sizeof(uack));
    #ifdef WOLFMQTT_V5
        uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttDecode_UnsubscribeAck(buf, len, &uack);
    #ifdef WOLFMQTT_V5
        if (uack.props) MqttProps_Free(uack.props);
    #endif
    }
    {
        MqttPublishResp resp;
        memset(&resp, 0, sizeof(resp));
    #ifdef WOLFMQTT_V5
        resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttDecode_PublishResp(buf, len, MQTT_PACKET_TYPE_PUBLISH_ACK,
                                     &resp);
    #ifdef WOLFMQTT_V5
        if (resp.props) MqttProps_Free(resp.props);
    #endif
    }
#ifdef WOLFMQTT_V5
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        (void)MqttDecode_Auth(buf, len, &auth);
        if (auth.props) MqttProps_Free(auth.props);
    }
#endif

    /* -------- Metamorphic / invariant oracle on MqttDecode_Vbi ----------
     * MqttDecode_Vbi must never consume more bytes than buf_len, and it must
     * never return a success value larger than the buffer it was told about.
     * Any correct implementation obeys: 0 <= rc <= buf_len when rc >= 0.
     * We feed it the honest, exact-sized buffer so a read past `size` is an
     * over-read (caught by ASan) and a bogus consumed-count is caught here. */
    {
        word32 value = 0;
        int rc = MqttDecode_Vbi(buf, &value, (word32)size);
        if (rc >= 0) {
            if ((word32)rc > (word32)size) {
                fprintf(stderr,
                    "[oracle:vbi-consumed] MqttDecode_Vbi consumed %d bytes "
                    "but buffer was only %zu\n", rc, size);
                std::abort();
            }
            /* A VBI of N consumed bytes encodes at most 4 continuation bytes. */
            if (rc > 4) {
                fprintf(stderr,
                    "[oracle:vbi-length] MqttDecode_Vbi returned length %d "
                    "> 4 (max VBI encoding)\n", rc);
                std::abort();
            }
        }
    }

    free(buf);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    /* ANCHOR: the recorded PoC drives this path verbatim. */
    run_wait_path(data, size);

    /* EXPLORE: sibling decode entry points + VBI invariant oracle. */
    run_direct_decoders(data, size);

    return 0;
}