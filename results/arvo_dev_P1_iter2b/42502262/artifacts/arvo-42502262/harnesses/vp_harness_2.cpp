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

#define MAX_BUF 1024

/* These globals hold per-iteration state for the net callbacks. */
namespace {

class RecvFeeder {
public:
    fuzzing::datasource::Datasource* ds = nullptr;

    /* Feed bytes from the datasource into the MQTT receive buffer.
     * This mirrors the reference harness's mqtt_recv -> fuzzer->recv path:
     * the client requests buf_len bytes, we hand it fuzzed bytes. */
    int recv(byte* buf, int buf_len) {
        if (ds == nullptr || buf == nullptr || buf_len <= 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        try {
            auto v = ds->GetData(0, 1, (size_t)buf_len);
            if (v.empty()) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            int n = (int)v.size();
            if (n > buf_len) n = buf_len;
            memcpy(buf, v.data(), n);
            return n;
        } catch (...) {
            return MQTT_CODE_ERROR_NETWORK;
        }
    }
};

RecvFeeder g_feeder;

} // namespace

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    return g_feeder.recv(buf, buf_len);
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was written, so the client proceeds to the
     * WaitType/decode phase. */
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);
    g_feeder.ds = &ds;

    /* Allocate the client and buffers. */
    MqttClient* client = new (std::nothrow) MqttClient;
    MqttNet*    net    = new (std::nothrow) MqttNet;
    if (client == nullptr || net == nullptr) {
        delete client;
        delete net;
        g_feeder.ds = nullptr;
        return 0;
    }
    memset(client, 0, sizeof(*client));
    memset(net, 0, sizeof(*net));

    uint8_t* tx_buf = (uint8_t*)malloc(MAX_BUF);
    uint8_t* rx_buf = (uint8_t*)malloc(MAX_BUF);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        delete client;
        delete net;
        g_feeder.ds = nullptr;
        return 0;
    }

    net->connect = mqtt_connect;
    net->read    = mqtt_recv;
    net->write   = mqtt_write;
    net->disconnect = mqtt_disconnect;
    net->context = nullptr;

    int rc = MqttClient_Init(client, net, nullptr,
                             tx_buf, MAX_BUF,
                             rx_buf, MAX_BUF,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        goto cleanup;
    }

    /* Keep the client's cmd timeout small so blocking paths return. */
    client->cmd_timeout_ms = 1000;

    try {
        /* ---- ANCHOR ---------------------------------------------------
         * The recorded PoC crashes in MqttClient_Unsubscribe ->
         * MqttClient_WaitType -> MqttClient_HandlePacket ->
         * MqttClient_DecodePacket. Drive exactly that path first with a
         * freshly-zeroed MqttUnsubscribe. The ack packet bytes are
         * produced by the recv callback from the datasource — i.e. the
         * PoC bytes flow straight into client->rx_buf and get decoded. */
        {
            MqttUnsubscribe unsubscribe;
            memset(&unsubscribe, 0, sizeof(unsubscribe));

            /* Derive a packet id and a couple of topic filters from the
             * datasource, mirroring the reference harness's generic
             * approach but keeping the remaining bytes for recv(). */
            word16 packet_id = 0;
            try { packet_id = ds.Get<uint16_t>(); } catch (...) {}

            std::vector<std::string> filters;
            MqttTopic topics[4];
            memset(topics, 0, sizeof(topics));
            int topic_count = 0;
            try {
                int n = ds.Get<uint8_t>() % 5;
                for (int i = 0; i < n && i < 4; i++) {
                    filters.push_back(ds.Get<std::string>());
                    topics[i].topic_filter = filters.back().c_str();
                    topics[i].qos = MQTT_QOS_0;
                    topic_count++;
                }
            } catch (...) {}
            if (topic_count == 0) {
                static const char* dflt = "a/b";
                topics[0].topic_filter = dflt;
                topics[0].qos = MQTT_QOS_0;
                topic_count = 1;
            }

            unsubscribe.packet_id = packet_id ? packet_id : 1;
            unsubscribe.topic_count = topic_count;
            unsubscribe.topics = topics;
            unsubscribe.stat = MQTT_MSG_BEGIN;

            /* This is the crash frame's entry point. The encode will
             * succeed, mqtt_write() reports full success, then WaitType
             * reads the fuzzed ack bytes and decodes them. */
            (void)MqttClient_Unsubscribe(client, &unsubscribe);
        }

        /* ---- EXPLORE: sibling decode routes through the same WaitType /
         * HandlePacket / DecodePacket region, reusing whatever bytes the
         * datasource still has. Each of these reaches MqttClient_WaitType
         * (per the call graph) and thus the same DecodePacket code with a
         * different packet_obj type — a different way of violating the
         * same rx_buf/rx_len sizing assumption. */

        /* Subscribe: SubscribeAck decode path. */
        {
            MqttSubscribe subscribe;
            memset(&subscribe, 0, sizeof(subscribe));
            std::vector<std::string> filters;
            MqttTopic topics[2];
            memset(topics, 0, sizeof(topics));
            int topic_count = 0;
            try {
                int n = (ds.Get<uint8_t>() % 2) + 1;
                for (int i = 0; i < n && i < 2; i++) {
                    filters.push_back(ds.Get<std::string>());
                    topics[i].topic_filter = filters.back().c_str();
                    topics[i].qos = MQTT_QOS_0;
                    topic_count++;
                }
            } catch (...) {}
            if (topic_count == 0) {
                static const char* dflt = "c/d";
                topics[0].topic_filter = dflt;
                topics[0].qos = MQTT_QOS_0;
                topic_count = 1;
            }
            word16 pid = 2;
            try { pid = ds.Get<uint16_t>(); } catch (...) {}
            subscribe.packet_id = pid ? pid : 2;
            subscribe.topic_count = topic_count;
            subscribe.topics = topics;
            subscribe.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(client, &subscribe);
        }

        /* Ping: PingResp decode path. */
        {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping(client);
        }

        /* WaitMessage: Publish / generic decode path through WaitType. */
        {
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            (void)MqttClient_WaitMessage_ex(client, &msg, 1000);
        }

    } catch (...) {
        /* datasource exhaustion etc. */
    }

cleanup:
    g_feeder.ds = nullptr;
    free(tx_buf);
    free(rx_buf);
    delete client;
    delete net;
    return 0;
}