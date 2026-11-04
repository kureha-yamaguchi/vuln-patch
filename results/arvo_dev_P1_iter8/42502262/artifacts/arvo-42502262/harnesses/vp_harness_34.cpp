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
#include <string>

/* ---- A self-contained recv/write scaffold that serves the fuzz bytes as a
   socket stream, exactly the way the reference harness delivers (data,size)
   to the MqttNet recv callback.  No length prefix, no re-encoding: the raw
   bytes ARE the incoming packet stream, consumed by MqttPacket_Read. ---- */

namespace {

struct FuzzStream {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

FuzzStream g_stream;

int my_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.len) ? (g_stream.len - g_stream.pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.buf + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int my_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend the whole write succeeded; we don't inspect tx */
    return buf_len;
}

int my_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Deliver the fuzz bytes as the socket read stream, VERBATIM — this is the
       same byte-to-API mapping the reference harness uses: the recorded PoC's
       bytes become the incoming packet(s) that MqttPacket_Read reads and
       MqttClient_DecodePacket parses.  No carving/re-encoding of the stream. */
    g_stream.buf = data;
    g_stream.len = size;
    g_stream.pos = 0;

    /* Allocate rx/tx buffers large enough for the parser to copy into. */
    const int RX_BUF_SZ = 1024;
    const int TX_BUF_SZ = 1024;
    std::vector<byte> rx_buf(RX_BUF_SZ, 0);
    std::vector<byte> tx_buf(TX_BUF_SZ, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = my_connect;
    net.read       = my_recv;
    net.write      = my_write;
    net.disconnect = my_disconnect;
    net.context    = &client;

    try {
        int rc = MqttClient_Init(&client, &net,
                                 /*msg_cb*/ NULL,
                                 tx_buf.data(), TX_BUF_SZ,
                                 rx_buf.data(), RX_BUF_SZ,
                                 /*cmd_timeout_ms*/ 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---------------------------------------------------------------------
       NEW ROUTE (explore first, before the anchored reproducer):
       Drive the SAME incoming stream through MqttClient_Subscribe, whose
       MQTT_MSG_WAIT path routes into MqttClient_WaitType ->
       MqttClient_DecodePacket and dispatches SUBSCRIBE_ACK decoding
       (MqttDecode_SubscribeAck) when the first header byte selects that type.
       Subscribe is already on the project's covered list, but here it runs on
       the recv-stream scaffold so the fuzzer can mutate the PoC into a
       SUBSCRIBE_ACK and exercise H2's return-code-array copy on this route.
       We skip the encode/send half by starting in MQTT_MSG_WAIT so the ack
       object is decoded directly from the stream.
       --------------------------------------------------------------------- */
    {
        MqttSubscribe subscribe;
        MqttTopic topic;
        memset(&subscribe, 0, sizeof(subscribe));
        memset(&topic, 0, sizeof(topic));

        std::string filter = "a";
        topic.topic_filter = filter.c_str();
        topic.qos = MQTT_QOS_0;

        subscribe.stat = MQTT_MSG_WAIT;   /* skip send, go straight to wait */
        subscribe.packet_id = (word16)((data[0] << 8) | data[1]);
        subscribe.topic_count = 1;
        subscribe.topics = &topic;
#ifdef WOLFMQTT_V5
        subscribe.protocol_level = client.protocol_level;
#endif

        g_stream.pos = 0; /* replay stream from the start for this call */
        try {
            (void)MqttClient_Subscribe(&client, &subscribe);
        } catch (...) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != NULL) {
            try { MqttClient_PropsFree(subscribe.ack.props); } catch (...) {}
            subscribe.ack.props = NULL;
        }
#endif
    }

    /* ---------------------------------------------------------------------
       ANCHOR (reproduce the original H1 route, with the PoC's own mapping):
       MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_DecodePacket
       dispatching UNSUBSCRIBE_ACK decoding (MqttDecode_UnsubscribeAck).
       The ack object is the fixed-size caller buffer the overflow writes past.
       We start in MQTT_MSG_WAIT so the incoming stream is decoded directly.
       --------------------------------------------------------------------- */
    {
        MqttUnsubscribe unsubscribe;
        MqttTopic topic;
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        memset(&topic, 0, sizeof(topic));

        std::string filter = "a";
        topic.topic_filter = filter.c_str();
        topic.qos = MQTT_QOS_0;

        unsubscribe.stat = MQTT_MSG_WAIT; /* skip send, wait for ack */
        unsubscribe.packet_id = (word16)((data[0] << 8) | data[1]);
        unsubscribe.topic_count = 1;
        unsubscribe.topics = &topic;
#ifdef WOLFMQTT_V5
        unsubscribe.protocol_level = client.protocol_level;
#endif

        g_stream.pos = 0; /* replay the PoC stream from the start */
        try {
            (void)MqttClient_Unsubscribe(&client, &unsubscribe);
        } catch (...) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != NULL) {
            try { MqttClient_PropsFree(unsubscribe.ack.props); } catch (...) {}
            unsubscribe.ack.props = NULL;
        }
#endif
    }

    return 0;
}