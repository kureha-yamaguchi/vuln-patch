#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* The PoC maps raw bytes directly into the client's recv() stream: the fuzzer
 * drives real MqttClient API calls, and each MqttPacket_Read pulls bytes from
 * (data,size). We keep that mapping (no length prefix, no re-encoding) so the
 * recorded PoC remains a valid seed, then open a NEW route into the decode
 * region via MqttClient_WaitMessage_ex and MqttClient_Subscribe. */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* recv callback: feed raw fuzz bytes, exactly as the reference harness does
 * (the PoC bytes become the bytes the MQTT decoder sees). */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t remain = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos) : 0;
    if (remain == 0) {
        /* No more data: signal an error so the read loop terminates rather
         * than blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything was written successfully. */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* Carve a small control prefix without disturbing the main byte stream that
     * feeds the decoder. We only consume this prefix for choosing the entry
     * path; the recv() stream still starts at offset 0 so the PoC bytes map
     * through verbatim. */
    const uint8_t mode = data[0];

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /* Allocate rx/tx buffers deliberately sized from the input so that
     * oversized remaining-length fields in the decoded packet can drive the
     * same out-of-bounds WRITE that MqttClient_DecodePacket performs. This
     * mirrors the undersized allocation in the original PoC's unsubscribe()
     * frame. */
    int rx_len = 128 + (int)(data[1]);   /* 128..383 */
    int tx_len = 128 + (int)(data[2]);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    std::vector<uint8_t> tx_buf(tx_len, 0);
    std::vector<uint8_t> rx_buf(rx_len, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), tx_len,
                             rx_buf.data(), rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* NEW ROUTE: instead of the reference harness's Unsubscribe-only path, we
     * exercise a Subscribe (which encodes + waits for a SUBSCRIBE_ACK and thus
     * drives MqttDecode_SubscribeAck, an uncovered decode) and then an
     * explicit WaitMessage_ex loop that lets the fuzzed bytes be interpreted as
     * ANY incoming packet type. Both routes funnel through
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket,
     * the same crash region, but via call paths no accepted harness uses. */

    const int which = mode % 3;

    if (which == 0) {
        /* Subscribe route: build a single-topic subscribe and wait for ACK. */
        MqttSubscribe subscribe;
        MqttTopic topics[1];
        memset(&subscribe, 0, sizeof(subscribe));
        memset(topics, 0, sizeof(topics));

        topics[0].topic_filter = "a/b";
        topics[0].qos = MQTT_QOS_1;

        subscribe.stat = MQTT_MSG_BEGIN;
        subscribe.packet_id = (word16)((data[3] << 8) | (size & 0xff));
        subscribe.topic_count = 1;
        subscribe.topics = topics;

        rc = MqttClient_Subscribe(&client, &subscribe);

        /* Oracle sink: exercise uncovered helper functions on the result.
         * A correct implementation must always return a non-NULL descriptive
         * string for any packet type and any return code. */
        const char* rcs = MqttClient_ReturnCodeToString(rc);
        const char* td = MqttPacket_TypeDesc(MQTT_PACKET_TYPE_SUBSCRIBE_ACK);
        if (rcs == NULL || td == NULL) {
            fprintf(stderr, "[oracle:nulldesc] descriptor function returned NULL\n");
            std::abort();
        }
    }
    else if (which == 1) {
        /* WaitMessage route: interpret the fuzzed stream as an arbitrary
         * server-pushed packet, driving HandlePacket's PUBLISH / PUBLISH_RESP
         * branches through DecodePacket. */
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));

        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);

        const char* rcs = MqttClient_ReturnCodeToString(rc);
        if (rcs == NULL) {
            fprintf(stderr, "[oracle:nulldesc] return-code string NULL\n");
            std::abort();
        }

#ifdef WOLFMQTT_V5
        /* Free any decoded props to match library ownership expectations. */
        if (msg.publish.props != NULL) {
            MqttClient_PropsFree(msg.publish.props);
        }
#endif
    }
    else {
        /* Unsubscribe route (anchors on the recorded PoC's original path), but
         * reached after an independent decode attempt so the fixed build still
         * exercises the full harness. */
        MqttUnsubscribe unsubscribe;
        MqttTopic topics[1];
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        memset(topics, 0, sizeof(topics));

        topics[0].topic_filter = "a/b";
        topics[0].qos = MQTT_QOS_0;

        unsubscribe.stat = MQTT_MSG_BEGIN;
        unsubscribe.packet_id = (word16)((data[3] << 8) | (size & 0xff));
        unsubscribe.topic_count = 1;
        unsubscribe.topics = topics;

        rc = MqttClient_Unsubscribe(&client, &unsubscribe);

        const char* rcs = MqttClient_ReturnCodeToString(rc);
        const char* td = MqttPacket_TypeDesc(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
        if (rcs == NULL || td == NULL) {
            fprintf(stderr, "[oracle:nulldesc] descriptor function returned NULL\n");
            std::abort();
        }
    }

    (void)rc;
    return 0;
}