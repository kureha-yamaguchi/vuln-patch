#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Simple byte-pump state: the fuzz input bytes are served to the client's
 * recv() callback in order, exactly as the reference harness feeds the
 * network simulation (no length prefix, no re-encoding). */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Network callbacks matching the reference harness signatures. */
static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t remaining = (g_state.pos < g_state.size)
                           ? (g_state.size - g_state.pos)
                           : 0;
    if (remaining == 0) {
        /* No more data to feed: signal error so waits terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) {
        n = remaining;
    }
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so the encode/send phase passes. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve one control byte to let mutations steer which packet-type byte
     * the decoder dispatches on, but DO NOT use it to re-encode the PoC:
     * the raw remaining bytes are still fed verbatim through recv().  We only
     * use it to decide which public entry path we drive first, so libFuzzer
     * can explore sibling routes (Subscribe vs Unsubscribe) into DecodePacket. */
    const uint8_t route_sel = data[0];

    /* Fixed-size network buffers for the client. */
    static const int kBufSize = 1024;
    byte* tx_buf = (byte*)malloc(kBufSize);
    byte* rx_buf = (byte*)malloc(kBufSize);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kBufSize);
    memset(rx_buf, 0, kBufSize);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, kBufSize,
                             rx_buf, kBufSize,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Set up the byte-pump so recv() serves the fuzz bytes verbatim.
     * This is the same bytes-to-API mapping as the reference harness: the
     * PoC bytes become the simulated received network stream, decoded by
     * MqttPacket_Read -> MqttClient_DecodePacket. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /* -------- NEW ROUTE: MqttClient_Subscribe (H1) ----------
     * MqttClient_Subscribe sends a SUBSCRIBE and waits for a SUBSCRIBE_ACK,
     * passing its fixed-size &subscribe.ack (MqttSubscribeAck) object into
     * MqttClient_WaitType -> MqttClient_DecodePacket.  The decoder dispatches
     * on the ATTACKER-CONTROLLED type byte in the received buffer; if that
     * byte selects a larger per-type decoder (or SUBSCRIBE_ACK with an
     * unbounded return-code count), the decode writes past the small ack
     * object -- the same root-cause assumption as the Unsubscribe crash,
     * reached through a different public entry point that no accepted harness
     * exercises. */
    {
        MqttSubscribe subscribe;
        MqttTopic topics[1];
        memset(&subscribe, 0, sizeof(subscribe));
        memset(topics, 0, sizeof(topics));

        static const char* kTopic = "a/b";
        topics[0].topic_filter = kTopic;
        topics[0].qos = MQTT_QOS_0;

        subscribe.stat = MQTT_MSG_BEGIN;
        subscribe.packet_id = 1;
        subscribe.topic_count = 1;
        subscribe.topics = topics;
#ifdef WOLFMQTT_V5
        subscribe.protocol_level = client.protocol_level;
#endif

        /* Drive the new route first, with the full fuzz stream available to
         * recv().  On a fixed build this runs to completion and the fuzzer
         * explores onward; on the vulnerable build a mismatched type byte
         * overflows subscribe.ack during decode. */
        (void)MqttClient_Subscribe(&client, &subscribe);

#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != nullptr) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
#endif
    }

    /* Reset the byte-pump so the second route sees the same bytes from the
     * start (equivalent-input exploration: same stream, different entry). */
    g_state.pos = 0;

    /* -------- ANCHOR: MqttClient_Unsubscribe --------
     * This mirrors the recorded PoC's own path (fuzzer.cpp::unsubscribe):
     * it waits for an UNSUBSCRIBE_ACK into the fixed-size &unsubscribe.ack
     * object.  Keeping it preserves the PoC-crashing anchor so the seed stays
     * valid, while the Subscribe call above opens the new sibling route. */
    {
        MqttUnsubscribe unsubscribe;
        MqttTopic utopics[1];
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        memset(utopics, 0, sizeof(utopics));

        static const char* kUTopic = "a/b";
        utopics[0].topic_filter = kUTopic;
        utopics[0].qos = MQTT_QOS_0;

        unsubscribe.stat = MQTT_MSG_BEGIN;
        unsubscribe.packet_id = 1;
        unsubscribe.topic_count = 1;
        unsubscribe.topics = utopics;
#ifdef WOLFMQTT_V5
        unsubscribe.protocol_level = client.protocol_level;
#endif

        /* route_sel lets mutations pick whether we also run the anchor;
         * either way libFuzzer retains coverage of both paths. */
        if ((route_sel & 0x01) == 0 || size >= 8) {
            (void)MqttClient_Unsubscribe(&client, &unsubscribe);
        }

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != nullptr) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}