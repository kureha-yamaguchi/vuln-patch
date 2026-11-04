#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#define MAX_TOPICS 50

/* Context carrying the fuzzer's datasource so the net callbacks can pull
 * bytes exactly the way the reference harness does. */
namespace {

struct FuzzCtx {
    fuzzing::datasource::Datasource* ds;
};

int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Deliver fuzzer bytes as the simulated network data - this is the SAME
 * mapping the reference harness uses: recv pulls a buffer from the
 * datasource and copies up to buf_len bytes into the rx buffer that
 * MqttPacket_Read / MqttClient_DecodePacket will consume. */
int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || ctx->ds == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    try {
        const auto data = ctx->ds->GetData(0);
        if (data.empty()) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        int copy = (int)data.size();
        if (copy > buf_len) copy = buf_len;
        memcpy(buf, data.data(), copy);
        return copy;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole thing was written so the encode->wait path proceeds */
    return buf_len;
}

int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

MqttQoS GetQoS(fuzzing::datasource::Datasource& ds) {
    switch ( ds.Get<uint8_t>() % 3 ) {
        case 0: return MQTT_QOS_0;
        case 1: return MQTT_QOS_1;
        default: return MQTT_QOS_2;
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    FuzzCtx ctx;
    ctx.ds = &ds;

    /* Buffers for the client, matching the reference harness pattern of
     * fuzzer-sized tx/rx buffers. */
    size_t tx_size = 0, rx_size = 0;
    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;

    MqttClient client;
    MqttNet net;
    bool client_inited = false;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &ctx;

    try {
        /* Mirror the reference harness's buffer sizing from the datasource,
         * so the byte split that precedes the rx payload is preserved. */
        tx_size = (ds.Get<uint16_t>() % 4096) + 16;
        rx_size = (ds.Get<uint16_t>() % 4096) + 16;
    } catch ( ... ) {
        return 0;
    }

    tx_buf = (uint8_t*)malloc(tx_size);
    rx_buf = (uint8_t*)malloc(rx_size);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf, (int)tx_size, rx_buf, (int)rx_size,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        goto cleanup;
    }
    client_inited = true;

#ifdef WOLFMQTT_V5
    /* Let the protocol level be driven by the fuzzer so V5 property-parsing
     * branches in the per-type decoders are exercised. */
    try {
        client.protocol_level = (ds.Get<uint8_t>() & 1) ?
            MQTT_CONNECT_PROTOCOL_LEVEL_5 : MQTT_CONNECT_PROTOCOL_LEVEL_4;
    } catch ( ... ) { }
#endif

    /* -------- NEW ROUTE: MqttClient_Subscribe (H1) --------
     * MqttClient_Subscribe encodes a SUBSCRIBE, then calls MqttClient_WaitType
     * with a fixed-size MqttSubscribeAck 'ack' object. The wire bytes we feed
     * via recv choose the decoded packet_type; if the type byte selects a
     * decoder whose write size exceeds the small ack object, the per-type
     * decoder writes past the end -- the same unchecked assumption as the
     * original Unsubscribe crash, reached via a distinct public entry point. */
    {
        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));

        /* Build a small set of topics the way the reference harness does,
         * consuming the matching prefix bytes so the rx payload aligns. */
        std::vector<std::string> topicStrings;
        std::vector<MqttTopic> topicArr;
        size_t numTopics = 0;
        try {
            numTopics = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
            if (numTopics == 0) numTopics = 1;
            for (size_t i = 0; i < numTopics; i++) {
                topicStrings.push_back(ds.Get<std::string>());
            }
        } catch ( ... ) {
            /* ensure at least one topic */
            if (topicStrings.empty()) topicStrings.push_back(std::string("t"));
        }
        numTopics = topicStrings.size();

        topicArr.resize(numTopics);
        for (size_t i = 0; i < numTopics; i++) {
            memset(&topicArr[i], 0, sizeof(MqttTopic));
            topicArr[i].topic_filter = topicStrings[i].c_str();
            try {
                topicArr[i].qos = GetQoS(ds);
            } catch ( ... ) {
                topicArr[i].qos = MQTT_QOS_0;
            }
        }

        word16 packet_id = 1;
        try {
            packet_id = ds.Get<uint16_t>();
        } catch ( ... ) { }
        if (packet_id == 0) packet_id = 1;

        subscribe.packet_id  = packet_id;
        subscribe.topic_count = (word16)numTopics;
        subscribe.topics      = topicArr.data();
        subscribe.stat        = MQTT_MSG_BEGIN;

        /* Drive the whole subscribe->wait->decode path. The remaining
         * datasource bytes become the rx payload via mqtt_recv, so the
         * attacker-controlled type/length fields flow into DecodePacket's
         * per-type decoder against the fixed-size subscribe.ack object. */
        rc = MqttClient_Subscribe(&client, &subscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != NULL) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
#endif
    }

    /* -------- ANCHOR: the original crash route via Unsubscribe --------
     * If the fuzzer still has bytes, replay the recorded-PoC-shaped path
     * through Unsubscribe so the known crash remains reachable on the
     * vulnerable build, while on the fixed build the Subscribe exploration
     * above has already run. */
    {
        MqttUnsubscribe unsubscribe;
        memset(&unsubscribe, 0, sizeof(unsubscribe));

        std::vector<std::string> uStrings;
        std::vector<MqttTopic> uTopics;
        size_t uNum = 0;
        try {
            uNum = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        } catch ( ... ) { }
        if (uNum == 0) uNum = 1;

        try {
            for (size_t i = 0; i < uNum; i++) {
                uStrings.push_back(ds.Get<std::string>());
            }
        } catch ( ... ) { }
        if (uStrings.empty()) uStrings.push_back(std::string("t"));
        uNum = uStrings.size();

        uTopics.resize(uNum);
        for (size_t i = 0; i < uNum; i++) {
            memset(&uTopics[i], 0, sizeof(MqttTopic));
            uTopics[i].topic_filter = uStrings[i].c_str();
            uTopics[i].qos = MQTT_QOS_0;
        }

        word16 u_pid = 1;
        try {
            u_pid = ds.Get<uint16_t>();
        } catch ( ... ) { }
        if (u_pid == 0) u_pid = 1;

        unsubscribe.packet_id   = u_pid;
        unsubscribe.topic_count = (word16)uNum;
        unsubscribe.topics      = uTopics.data();
        unsubscribe.stat        = MQTT_MSG_BEGIN;

        rc = MqttClient_Unsubscribe(&client, &unsubscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != NULL) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

cleanup:
    if (client_inited) {
        MqttClient_DeInit(&client);
    }
    free(tx_buf);
    free(rx_buf);
    return 0;
}