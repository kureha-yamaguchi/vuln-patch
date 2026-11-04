#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ---- recv feed state: the fuzzed bytes are the "network" byte stream ---- */
namespace {
struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};
FeedState g_feed;

int my_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}
int my_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.len) ? (g_feed.len - g_feed.pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}
int my_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    return buf_len;
}
int my_disconnect(void* ctx) { (void)ctx; return MQTT_CODE_SUCCESS; }

/* oracle: MqttDecode_Vbi must never claim to consume more than buf_len bytes,
 * and the consumed length must never be negative-unless-error. We cannot wrap
 * the static function, but we can sanity-check the direct decoders below. */
void check_decode_result(const char* who, int rc, int inlen) {
    if (rc > inlen) {
        fprintf(stderr,
            "[oracle:consume_overrun] %s returned rc=%d > input length %d\n",
            who, rc, inlen);
        std::abort();
    }
}
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---------------------------------------------------------------------
     * EXPLORE FIRST: drive the sibling decode entry points directly on the
     * same bytes. All of them route into MqttDecode_Vbi / MqttDecode_Props
     * via the identical "buf_len - (buf - pbuf)" property-length arithmetic
     * that is the root cause. These run BEFORE the anchored crash path so
     * their coverage counts even on the vulnerable build.
     *
     * We feed a mutable, exactly-sized heap copy so ASan catches any read
     * past the real end of the buffer (the whole point of the root cause).
     * ------------------------------------------------------------------- */
    {
        std::vector<uint8_t> hb(data, data + size);
        byte* rx = hb.data();
        int rx_len = (int)hb.size();

        {
            MqttConnectAck o;
            memset(&o, 0, sizeof(o));
#ifdef WOLFMQTT_V5
            o.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int rc = MqttDecode_ConnectAck(rx, rx_len, &o);
            if (rc >= 0) check_decode_result("MqttDecode_ConnectAck", rc, rx_len);
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
        {
            std::vector<uint8_t> hb2(data, data + size);
            MqttAuth o;
            memset(&o, 0, sizeof(o));
            int rc = MqttDecode_Auth(hb2.data(), (int)hb2.size(), &o);
            if (rc >= 0) check_decode_result("MqttDecode_Auth", rc, (int)hb2.size());
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
        {
            std::vector<uint8_t> hb2(data, data + size);
            MqttPublish o;
            memset(&o, 0, sizeof(o));
#ifdef WOLFMQTT_V5
            o.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int rc = MqttDecode_Publish(hb2.data(), (int)hb2.size(), &o);
            if (rc >= 0) check_decode_result("MqttDecode_Publish", rc, (int)hb2.size());
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
        {
            std::vector<uint8_t> hb2(data, data + size);
            MqttUnsubscribeAck o;
            memset(&o, 0, sizeof(o));
#ifdef WOLFMQTT_V5
            o.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int rc = MqttDecode_UnsubscribeAck(hb2.data(), (int)hb2.size(), &o);
            if (rc >= 0) check_decode_result("MqttDecode_UnsubscribeAck", rc, (int)hb2.size());
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
        {
            std::vector<uint8_t> hb2(data, data + size);
            MqttPublishResp o;
            memset(&o, 0, sizeof(o));
#ifdef WOLFMQTT_V5
            o.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* use the actual type nibble from the input for variety */
            byte t = (byte)(data[0] >> 4);
            int rc = MqttDecode_PublishResp(hb2.data(), (int)hb2.size(), t, &o);
            if (rc >= 0) check_decode_result("MqttDecode_PublishResp", rc, (int)hb2.size());
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
        {
            /* The anchored decoder: DISCONNECT -> Vbi -> Props -> Vbi.
             * This is the exact faulting call graph from the crash report,
             * reached directly for a clean innermost frame. */
            std::vector<uint8_t> hb2(data, data + size);
            MqttDisconnect o;
            memset(&o, 0, sizeof(o));
            int rc = MqttDecode_Disconnect(hb2.data(), (int)hb2.size(), &o);
            if (rc >= 0) check_decode_result("MqttDecode_Disconnect", rc, (int)hb2.size());
#ifdef WOLFMQTT_V5
            if (o.props) MqttProps_Free(o.props);
#endif
        }
    }

    /* ---------------------------------------------------------------------
     * ANCHOR: reproduce the recorded PoC's real path through the client,
     * keeping the reference harness's bytes->API mapping (the fuzzed bytes
     * are the network recv stream, passed verbatim with no re-encoding).
     * MqttClient_WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect
     * -> Decode_Props -> Decode_Vbi  (exact crash call chain).
     * ------------------------------------------------------------------- */
    g_feed.buf = data;
    g_feed.len = size;
    g_feed.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = my_connect;
    net.read    = my_recv;
    net.write   = my_write;
    net.disconnect = my_disconnect;
    net.context = &client;

    /* Allocate exactly-sized rx/tx buffers so ASan has tight bounds on the
     * client's own working buffer (the "memory involved" in the report was
     * the client rx buffer allocated at Initialize()). */
    const int RXSZ = 1024;
    const int TXSZ = 1024;
    byte* rx_buf = (byte*)malloc(RXSZ);
    byte* tx_buf = (byte*)malloc(TXSZ);
    if (!rx_buf || !tx_buf) {
        free(rx_buf); free(tx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TXSZ, rx_buf, RXSZ,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    client.enable_eof = 1;
#endif

    /* Drive the wait loop. This feeds the fuzzed bytes through the full
     * packet reader into MqttClient_DecodePacket and onward into the
     * disconnect/props/vbi chain that crashed. Re-enter a few times so the
     * state machine (MQTT_MSG_WAIT / READ / READ_PAYLOAD) gets exercised and
     * sibling re-entrant paths are reached. */
    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(&client, 1000);
        if (rc == MQTT_CODE_ERROR_NETWORK || rc == MQTT_CODE_ERROR_BAD_ARG)
            break;
        if (g_feed.pos >= g_feed.len)
            break;
    }

    /* touch a couple of cheap query helpers in-region */
    (void)MqttClient_ReturnCodeToString(rc);

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}