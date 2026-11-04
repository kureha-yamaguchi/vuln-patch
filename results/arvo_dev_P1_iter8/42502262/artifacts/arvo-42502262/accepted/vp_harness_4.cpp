#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- recv/write backing store: feed the fuzz bytes as the recv stream ----
namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->pos >= c->size) {
        /* no more data: signal an error rather than block */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->size - c->pos;
    size_t want = (size_t)buf_len;
    size_t n = (want < avail) ? want : avail;
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Backing buffers for the client's rx/tx working space */
    const int kBufLen = 1024;
    byte* tx_buf = (byte*)malloc(kBufLen);
    byte* rx_buf = (byte*)malloc(kBufLen);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kBufLen);
    memset(rx_buf, 0, kBufLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kBufLen,
                             rx_buf, kBufLen,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* exercise both protocol levels based on a carved byte */
    client.protocol_level = (data[0] & 0x01) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                             : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* ---- H3: drive the PUBLISH decode branch via MqttClient_Publish_ex ----
     * MqttClient_Publish_ex -> MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket (PUBLISH branch) -> MqttDecode_Publish.
     *
     * The publish object must start in MQTT_MSG_BEGIN so that the client sends
     * then waits for a response; the fuzzed recv stream (the PoC bytes) is then
     * decoded as the incoming packet via MqttPacket_Read -> DecodePacket, with
     * the PUBLISH type nibble / remaining-length / topic-length fields taken
     * straight from the wire (i.e. the fuzz bytes), unclamped.
     */
    {
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));

        /* A minimal, valid-looking outgoing publish; the server response (the
         * fuzzed recv bytes) is what reaches DecodePacket. */
        static const char topic_name[] = "a";
        publish.topic_name = topic_name;
        publish.topic_name_len = (word16)(sizeof(topic_name) - 1);
        publish.packet_id = (word16)(((unsigned)data[1] << 8) | data[2]);

        /* QoS carved from fuzz byte: QoS1/2 make WaitType wait for an ack,
         * which routes the recv stream through DecodePacket. */
        switch (data[3] % 3) {
            case 0: publish.qos = MQTT_QOS_0; break;
            case 1: publish.qos = MQTT_QOS_1; break;
            default: publish.qos = MQTT_QOS_2; break;
        }
        publish.duplicate = 0;
        publish.retain = 0;
        publish.stat = MQTT_MSG_BEGIN;

        /* small payload owned by us */
        static byte payload_buf[4] = { 'x', 'y', 'z', 0 };
        publish.buffer = payload_buf;
        publish.total_len = 3;
        publish.buffer_len = 3;

#ifdef WOLFMQTT_V5
        publish.protocol_level = client.protocol_level;
#endif

        try {
            rc = MqttClient_Publish_ex(&client, &publish, NULL);
            (void)rc;
        } catch (...) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }
    }

    /* ---- Secondary route: let an arbitrary incoming packet reach DecodePacket
     * via MqttClient_WaitMessage_ex, re-feeding the same stream from a reset
     * position so the PUBLISH branch (and other branches) can be hit with the
     * raw fuzz bytes as the inbound packet. This opens a second public entry.
     */
    {
        ctx.pos = 0; /* re-feed the same fuzzed stream */

        MqttObject msg;
        memset(&msg, 0, sizeof(msg));

        try {
            rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
            (void)rc;
        } catch (...) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* free any props the decode may have allocated onto the msg */
        try {
            if (msg.publish.props != NULL) {
                MqttClient_PropsFree(msg.publish.props);
            }
        } catch (...) { }
#endif
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}