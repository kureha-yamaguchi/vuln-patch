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

/* Route-in context: feed the fuzzed bytes as the "network" stream that
 * MqttPacket_Read pulls into client->rx_buf, then drive the decode region
 * through MqttClient_WaitMessage_ex -- a sibling entry point to the
 * MqttClient_Unsubscribe path named in the crash. Same root cause:
 * MqttClient_DecodePacket trusts client->packet.buf_len (the MqttPacket_Read
 * return) against a rx_buf whose size the harness controls. */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;

    int rx_buf_cap; /* real capacity of the rx buffer we gave the client */
};

int net_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedCtx* c = static_cast<FeedCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    if (c->pos >= c->size)
        return MQTT_CODE_ERROR_TIMEOUT;
    size_t avail = c->size - c->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so MqttClient_* send paths proceed. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve: first byte selects the rx_buf capacity bucket; this is the
     * same adversarial knob the reference harness exposed via its
     * malloc of the rx/tx buffers at fuzzer.cpp:276. We deliberately let
     * the rx buffer be smaller than a maximal MQTT packet so a decode that
     * trusts buf_len can run off the end -- the sibling of the WRITE OOB. */
    const uint8_t sel = data[0];
    const uint8_t mode = data[1];

    /* Buckets: keep small enough to be interesting but >= header min. */
    static const int caps[] = { 8, 16, 24, 32, 64, 128, 256, 512 };
    int rx_cap = caps[sel % (sizeof(caps) / sizeof(caps[0]))];
    int tx_cap = 1024;

    const uint8_t* payload = data + 2;
    size_t payload_size = size - 2;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FeedCtx ctx;
    ctx.data = payload;
    ctx.size = payload_size;
    ctx.pos = 0;
    ctx.rx_buf_cap = rx_cap;

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &ctx;

    byte* tx_buf = static_cast<byte*>(malloc(tx_cap));
    byte* rx_buf = static_cast<byte*>(malloc(rx_cap));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_cap);
    memset(rx_buf, 0, rx_cap);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_cap,
                             rx_buf, rx_cap,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- NEW ROUTE: drive the decode region via MqttClient_WaitMessage_ex
     * rather than through MqttClient_Unsubscribe. This enters
     * MqttClient_WaitType -> MqttClient_DecodePacket / MqttClient_HandlePacket
     * with a fuzzer-controlled stream and an undersized rx_buf. ---- */
    {
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));

        /* Repeated / re-entrant use: pump several messages so the
         * MqttMsgStat machine walks MQTT_MSG_BEGIN -> WAIT -> READ ->
         * READ_PAYLOAD and the publish-response ack-encode paths fire. */
        for (int i = 0; i < 4 && ctx.pos < ctx.size; i++) {
            rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);

            /* Oracle: whatever was decoded, the recorded packet length
             * must never claim to exceed the buffer we actually handed
             * the client. MqttClient_DecodePacket reads/writes rx_buf up
             * to client.packet.buf_len; if buf_len > rx_cap, any correct
             * implementation has already violated its buffer contract. */
            if (client.packet.buf_len > (word32)rx_cap) {
                fprintf(stderr,
                    "[oracle:buf_len_gt_rxcap] packet.buf_len=%u rx_cap=%d\n",
                    (unsigned)client.packet.buf_len, rx_cap);
                std::abort();
            }

#ifdef WOLFMQTT_NONBLOCK
            if (rc == MQTT_CODE_CONTINUE)
                continue;
#endif
            if (rc < 0)
                break;
        }
    }

    /* ---- Also exercise the original-style unsubscribe route once, so this
     * harness still touches the exact crash frame via its public entry
     * point, but only after the new route above has run (so on a fixed
     * build the new exploration still happens). ---- */
    if ((mode & 0x1) && ctx.pos < ctx.size) {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        std::string topicStr;
        /* use a slice of remaining payload as a topic filter string */
        {
            size_t take = (ctx.size - ctx.pos);
            if (take > 32) take = 32;
            topicStr.assign(reinterpret_cast<const char*>(ctx.data + ctx.pos),
                            take);
        }

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topicStr.c_str();
        topics[0].qos = MQTT_QOS_0;

        unsub.packet_id = (word16)((data[2 % size] << 8) | data[3 % size]);
        unsub.topic_count = 1;
        unsub.topics = topics;

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;

        if (client.packet.buf_len > (word32)rx_cap) {
            fprintf(stderr,
                "[oracle:buf_len_gt_rxcap_unsub] packet.buf_len=%u rx_cap=%d\n",
                (unsigned)client.packet.buf_len, rx_cap);
            std::abort();
        }

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
        }
#endif
    }

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}