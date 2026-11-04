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

/* This harness opens the UNSUBSCRIBE route into the decode region.
 * It mirrors the reference harness's byte-to-API mapping: fuzz bytes are
 * consumed through a fuzzing::datasource::Datasource and fed to the client
 * via the real MqttNet recv callback. The anchored call is
 * MqttClient_Unsubscribe, which drives MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket on client->rx_buf whose
 * declared length comes from the parsed fixed header. */

namespace {

struct FuzzCtx {
    fuzzing::datasource::Datasource* ds;
    bool recv_exhausted;
};

static int mqtt_connect(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* The recv callback is the real path the reference harness uses to feed the
 * PoC bytes into MqttPacket_Read -> client->rx_buf. We pull exactly buf_len
 * bytes out of the datasource so the PoC consumption order is preserved. */
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    MqttClient* client = static_cast<MqttClient*>(context);
    FuzzCtx* fc = client ? static_cast<FuzzCtx*>(client->ctx) : nullptr;
    if (fc == nullptr || fc->ds == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (fc->recv_exhausted) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    try {
        /* Mirror reference datasource usage: pull a std::vector of bytes. */
        const auto chunk = fc->ds->GetData(0);
        int n = (int)chunk.size();
        if (n <= 0) {
            fc->recv_exhausted = true;
            return MQTT_CODE_ERROR_NETWORK;
        }
        if (n > buf_len) {
            n = buf_len;
        }
        memcpy(buf, chunk.data(), (size_t)n);
        return n;
    } catch ( ... ) {
        fc->recv_exhausted = true;
        return MQTT_CODE_ERROR_NETWORK;
    }
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was written so the state machine advances to
     * the WAIT/recv stage (where the decode crash lives). */
    return buf_len;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    FuzzCtx fc;
    fc.ds = &ds;
    fc.recv_exhausted = false;

    /* Allocate the tx/rx buffers the client uses. These are what
     * MqttClient_DecodePacket writes into; sizing them from the fuzz input
     * (as the reference harness does for its allocations) is part of the
     * root-cause exposure: a declared remaining-length larger than the
     * buffer leads to the overflow. */
    uint16_t rx_sel = 0, tx_sel = 0;
    try {
        rx_sel = ds.Get<uint16_t>();
        tx_sel = ds.Get<uint16_t>();
    } catch ( ... ) {
        return 0;
    }

    /* Keep buffers modest so decode of an over-large remaining length writes
     * past the allocation, matching the PoC-shaped undersized-buffer root
     * cause. */
    int rx_size = 32 + (rx_sel % 512);
    int tx_size = 32 + (tx_sel % 512);

    uint8_t* rx_buf = (uint8_t*)malloc((size_t)rx_size);
    uint8_t* tx_buf = (uint8_t*)malloc((size_t)tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, (size_t)rx_size);
    memset(tx_buf, 0, (size_t)tx_size);

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf, tx_size, rx_buf, rx_size, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    client.ctx = &fc;

    /* ---- NEW ROUTE: the UNSUBSCRIBE entry path ----
     * MqttClient_Unsubscribe encodes an UNSUBSCRIBE, pretends to send it,
     * then waits for UNSUBSCRIBE_ACK; MqttClient_WaitType reads from the net
     * (our fuzz recv) and calls MqttClient_DecodePacket on client->rx_buf.
     * This is the exact crash chain from the report, but reached through the
     * real public entry point no accepted harness exercised. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    /* Build topic list from the datasource, mirroring the reference harness's
     * Topic/Topics construction (bytes -> string topic_filter). */
    std::vector<std::string> topic_strings;
    MqttTopic topics[8];
    memset(topics, 0, sizeof(topics));
    int numTopics = 0;
    try {
        uint8_t nt = ds.Get<uint8_t>() % 8;
        for (int i = 0; i < (int)nt; i++) {
            topic_strings.push_back(ds.Get<std::string>());
        }
        numTopics = (int)topic_strings.size();
        for (int i = 0; i < numTopics; i++) {
            topics[i].topic_filter = topic_strings[i].c_str();
            topics[i].qos = MQTT_QOS_0;
        }
    } catch ( ... ) {
        /* fall through with whatever topics we assembled */
    }

    if (numTopics == 0) {
        topics[0].topic_filter = "t";
        topics[0].qos = MQTT_QOS_0;
        numTopics = 1;
    }

    unsub.packet_id = 1;
    unsub.topic_count = numTopics;
    unsub.topics = topics;
    unsub.stat = MQTT_MSG_BEGIN;

    /* Anchored call: drives the recorded PoC bytes through the recv path into
     * MqttClient_DecodePacket. */
    rc = MqttClient_Unsubscribe(&client, &unsub);
    (void)rc;

    /* Exploration after the anchor (runs only on a fixed build where the
     * unsubscribe crash is gone): keep draining the same byte stream through
     * a second wait-type path via a re-entrant unsubscribe, exercising the
     * response-list add/remove bookkeeping and MqttProps_Free on ack props. */
    if (unsub.ack.props != NULL) {
        MqttClient_PropsFree(unsub.ack.props);
        unsub.ack.props = NULL;
    }

    memset(&unsub.ack, 0, sizeof(unsub.ack));
    unsub.packet_id = 2;
    unsub.stat = MQTT_MSG_BEGIN;
    rc = MqttClient_Unsubscribe(&client, &unsub);
    (void)rc;

    if (unsub.ack.props != NULL) {
        MqttClient_PropsFree(unsub.ack.props);
        unsub.ack.props = NULL;
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}