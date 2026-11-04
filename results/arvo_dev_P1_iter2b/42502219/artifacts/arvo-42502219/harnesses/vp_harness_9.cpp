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

/*
 * Sibling-route harness for the MqttDecode_Vbi / MqttDecode_Props
 * heap-buffer-overflow.
 *
 * Root cause: MqttDecode_Vbi walks the variable-byte-integer while the
 * continuation bit is set, trusting buf_len; MqttDecode_Props then trusts
 * prop_len and consumes property payload past the real buffer. The original
 * PoC reached this via DISCONNECT. This harness opens a DIFFERENT route in:
 * MqttClient_Subscribe() (a public entry point no accepted harness calls),
 * which internally waits for a SUBSCRIBE_ACK and drives
 * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_SubscribeAck
 * -> MqttDecode_Props -> MqttDecode_Vbi over the same fuzzed bytes.
 *
 * The fuzzed bytes are fed to the client's rx_buf via the recv() network
 * callback exactly as the reference harness does (raw, no re-encoding), so
 * the recorded PoC remains a valid seed.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_state;

/* Network callbacks: feed the raw fuzz bytes straight into rx_buf. */
static int cb_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

static int cb_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.off <= g_state.size) ? (g_state.size - g_state.off) : 0;
    if (avail == 0) {
        /* No more data: report error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

static int cb_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* Pretend everything was written. */
    return buf_len;
}

static int cb_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.off  = 0;

    /* rx/tx buffers sized to a fixed amount; the recv callback fills rx_buf
       from the fuzzed bytes, matching the reference harness mapping. */
    const int kBufLen = 4096;
    std::vector<byte> rx_buf(kBufLen, 0);
    std::vector<byte> tx_buf(kBufLen, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = cb_connect;
    net.read       = cb_recv;
    net.write      = cb_write;
    net.disconnect = cb_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Route A: SUBSCRIBE. MqttClient_Subscribe builds a subscribe request,
       "sends" it (swallowed by cb_write), then blocks in MqttClient_WaitType
       waiting for a SUBSCRIBE_ACK. WaitType reads our fuzzed bytes into
       rx_buf and runs MqttClient_DecodePacket, which dispatches on the packet
       type byte we control -> MqttDecode_SubscribeAck -> MqttDecode_Props ->
       MqttDecode_Vbi. This is a distinct entry path from the DISCONNECT PoC. */
    {
        MqttSubscribe sub;
        MqttTopic topic;
        memset(&sub, 0, sizeof(sub));
        memset(&topic, 0, sizeof(topic));

        topic.topic_filter = "a";
        topic.qos = MQTT_QOS_0;

        sub.packet_id = 1;
        sub.topic_count = 1;
        sub.topics = &topic;

        /* This drives the full client wait/decode machinery over fuzz bytes. */
        (void)MqttClient_Subscribe(&client, &sub);

    #ifdef WOLFMQTT_V5
        if (sub.props != NULL) {
            MqttProps_Free(sub.props);
            sub.props = NULL;
        }
        if (sub.ack.props != NULL) {
            MqttProps_Free(sub.ack.props);
            sub.ack.props = NULL;
        }
    #endif
    }

    /* Metamorphic / consistency oracle on the raw bytes, independent of the
       client state machine. We decode the same buffer as a DISCONNECT (the
       original crash path) and compare the Vbi-reported property length
       against the real remaining buffer. Any correct decoder must never
       accept a props_len that exceeds the available bytes after the VBI --
       MqttDecode_Props would otherwise read out of bounds. If the library
       returns success yet the decoded structure implies it consumed more than
       the buffer holds, that is a sibling of the reported bug. */
    {
        /* Reset read offset so the direct decode sees the same bytes. */
        int rx_len = (int)(size > (size_t)kBufLen ? (size_t)kBufLen : size);
        if (rx_len >= MQTT_PACKET_HEADER_MIN_SIZE) {
            std::vector<byte> local(rx_len);
            memcpy(local.data(), data, (size_t)rx_len);

            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));

            int drc = MqttDecode_Disconnect(local.data(), rx_len, &disc);

            if (drc >= 0) {
                /* Oracle: a successfully decoded packet must not claim a total
                   length larger than the buffer we actually supplied. */
                if (drc > rx_len) {
                    fprintf(stderr,
                        "[oracle:disc-overrun] decoded len %d > buf %d\n",
                        drc, rx_len);
                    std::abort();
                }
            }

        #ifdef WOLFMQTT_V5
            if (disc.props != NULL) {
                MqttProps_Free(disc.props);
                disc.props = NULL;
            }
        #endif
        }
    }

    /* Route B: UNSUBSCRIBE, another public entry point into WaitType/Decode,
       re-driving the (already consumed, now exhausted) stream. This exercises
       MqttClient_Unsubscribe -> MqttClient_WaitType with a different wait
       type, covering the UNSUBSCRIBE_ACK dispatch path in DecodePacket. */
    {
        g_state.off = 0; /* allow the recv callback to replay the bytes */

        MqttUnsubscribe unsub;
        MqttTopic topic;
        memset(&unsub, 0, sizeof(unsub));
        memset(&topic, 0, sizeof(topic));

        topic.topic_filter = "a";
        topic.qos = MQTT_QOS_0;

        unsub.packet_id = 2;
        unsub.topic_count = 1;
        unsub.topics = &topic;

        (void)MqttClient_Unsubscribe(&client, &unsub);

    #ifdef WOLFMQTT_V5
        if (unsub.props != NULL) {
            MqttProps_Free(unsub.props);
            unsub.props = NULL;
        }
        if (unsub.ack.props != NULL) {
            MqttProps_Free(unsub.ack.props);
            unsub.ack.props = NULL;
        }
    #endif
    }

    MqttClient_DeInit(&client);
    return 0;
}