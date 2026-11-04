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

/* Harness H5: open the MqttClient_Connect route into MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket, then also drive the
 * anchored MqttClient_Unsubscribe path. The broker reply is the fuzz-fed
 * byte stream; its first fixed-header type nibble is controlled by the
 * fuzzer, so a reply that is NOT a CONNACK (or not an UNSUBACK) is decoded
 * into the smaller caller-supplied packet_obj, overflowing it. */

#define RXTX_BUF_SZ 1024

namespace {

struct Transport {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Transport* t = static_cast<Transport*>(context);
    if (t == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (t->pos >= t->size) {
        /* No more data; signal error so the state machine unwinds. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = t->size - t->pos;
    size_t n = (size_t)buf_len < remain ? (size_t)buf_len : remain;
    memcpy(buf, t->data + t->pos, n);
    t->pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was written so the API proceeds to WaitType. */
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    /* ---- Fixed scaffold: client + net, mirroring the reference harness ---- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    Transport transport;
    transport.data = data;
    transport.size = size;
    transport.pos = 0;

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &transport;

    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(RXTX_BUF_SZ));
    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(RXTX_BUF_SZ));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, RXTX_BUF_SZ,
                             rx_buf, RXTX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* v5 enables the protocol_level write + props decode branch in
     * DecodePacket, which is the branch the root cause names. */
    {
        uint8_t pl;
        try {
            pl = ds.Get<uint8_t>();
        } catch (...) {
            pl = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        }
        client.protocol_level = (pl & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                         : MQTT_CONNECT_PROTOCOL_LEVEL_4;
    }
#endif

    /* ---- NEW ROUTE (H5): MqttClient_Connect ----
     * Allocate the connect struct on the heap so the embedded MqttConnectAck
     * (connect->ack) is a bounded heap object. The broker reply is the fuzz
     * bytes; if its first fixed-header type nibble is not CONNACK, DecodePacket
     * casts the reply into the (possibly smaller) ack object and writes
     * protocol_level / packet fields past it. */
    MqttConnect* connect = static_cast<MqttConnect*>(malloc(sizeof(MqttConnect)));
    if (connect != nullptr) {
        memset(connect, 0, sizeof(*connect));

        std::string client_id;
        try {
            client_id = ds.Get<std::string>();
        } catch (...) {
            client_id = "fuzz";
        }

        connect->keep_alive_sec = 10;
        connect->clean_session = 1;
        connect->client_id = client_id.c_str();
        connect->stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
        connect->protocol_level = client.protocol_level;
#endif

        /* This drives MqttClient_WaitType(&connect->ack, CONNECT_ACK, ...)
         * -> MqttClient_HandlePacket -> MqttClient_DecodePacket on the
         * fuzzer-controlled reply. */
        (void)MqttClient_Connect(&client, connect);

        free(connect);
    }

    /* ---- ANCHOR: MqttClient_Unsubscribe ----
     * Reset the transport so the recorded PoC bytes are presented to the
     * unsubscribe wait path exactly as the reference harness presents them:
     * the whole fuzz buffer is the broker reply, consumed from the start. */
    transport.pos = 0;

    MqttUnsubscribe* unsubscribe =
        static_cast<MqttUnsubscribe*>(malloc(sizeof(MqttUnsubscribe)));
    if (unsubscribe != nullptr) {
        memset(unsubscribe, 0, sizeof(*unsubscribe));

        /* One topic, as the reference harness does for unsubscribe. */
        std::string topic_filter;
        try {
            topic_filter = ds.Get<std::string>();
        } catch (...) {
            topic_filter = "t";
        }

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = topic_filter.c_str();
        topic.qos = MQTT_QOS_0;

        uint16_t packet_id;
        try {
            packet_id = ds.Get<uint16_t>();
        } catch (...) {
            packet_id = 1;
        }

        unsubscribe->packet_id = packet_id;
        unsubscribe->topic_count = 1;
        unsubscribe->topics = &topic;
        unsubscribe->stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
        unsubscribe->protocol_level = client.protocol_level;
#endif

        /* Drives &unsubscribe->ack (small MqttUnsubscribeAck) through
         * WaitType -> HandlePacket -> DecodePacket on the fuzzed reply,
         * reproducing the recorded crash path when the reply type mismatches. */
        (void)MqttClient_Unsubscribe(&client, unsubscribe);

#ifdef WOLFMQTT_V5
        if (unsubscribe->ack.props != NULL) {
            MqttClient_PropsFree(unsubscribe->ack.props);
        }
#endif
        free(unsubscribe);
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}