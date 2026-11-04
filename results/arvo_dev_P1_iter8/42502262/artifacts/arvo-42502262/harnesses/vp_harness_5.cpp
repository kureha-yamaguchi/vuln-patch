#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4: MqttDecode_PublishResp sibling route.
 *
 * Route-in: MqttClient_Publish_ex(QoS1/2) -> MqttClient_WaitType waits for
 * PUBLISH_ACK/REC -> MqttClient_HandlePacket -> MqttClient_DecodePacket ->
 * MqttDecode_PublishResp on fuzzer-supplied recv stream.
 *
 * Also exercises MqttClient_Connect as a distinct public entry point
 * (not in the already-covered list) to drive the same bytes through the
 * CONNECT_ACK decode path before the anchored Publish wait.
 *
 * The recv callback streams (data,size) verbatim into client->rx_buf, so the
 * recorded PoC bytes land in the same place the reference harness put them:
 * the fixed header remaining-length VBI + payload are fuzzer-owned.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->pos >= c->size) {
        /* Nothing left: surface as a network error so the client stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->size - c->pos;
    size_t n = (static_cast<size_t>(buf_len) < avail)
                   ? static_cast<size_t>(buf_len)
                   : avail;
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return static_cast<int>(n);
}

int fuzz_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/) {
    /* Pretend all bytes were written so the client proceeds to the wait. */
    return buf_len;
}

int fuzz_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of header bytes for the decode to do anything. */
    if (size < 2) {
        return 0;
    }

    /* Carve small control fields from the tail so the bulk of the input
     * (the PoC prefix) is handed to the recv stream untouched, preserving
     * the bytes-to-rx_buf mapping that makes the PoC a valid seed. */
    const uint8_t ctrl = data[size - 1];
    const uint8_t qos_sel = ctrl % 3; /* 0,1,2 */
    MqttQoS qos = (qos_sel == 0)   ? MQTT_QOS_0
                  : (qos_sel == 1) ? MQTT_QOS_1
                                   : MQTT_QOS_2;
    /* If QoS0 is chosen the publish path won't wait for a resp, so force
     * at least QoS1 for most inputs to reach MqttDecode_PublishResp. */
    if (qos == MQTT_QOS_0) {
        qos = ((ctrl & 0x8) != 0) ? MQTT_QOS_1 : MQTT_QOS_2;
    }

    const bool do_connect = (ctrl & 0x40) != 0;

    FuzzCtx fctx;
    fctx.data = data;
    fctx.size = size;
    fctx.pos = 0;

    /* Fixed-size buffers owned by the harness. */
    static const int kBufLen = 1024;
    std::vector<byte> tx_buf(kBufLen);
    std::vector<byte> rx_buf(kBufLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &fctx;

    try {
        int rc = MqttClient_Init(&client, &net, /*msg_cb=*/nullptr,
                                 tx_buf.data(), kBufLen,
                                 rx_buf.data(), kBufLen,
                                 /*cmd_timeout_ms=*/1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

        /* Optional distinct route-in: drive the same stream through the
         * CONNECT path (reaches MqttDecode_ConnectAck via DecodePacket). */
        if (do_connect) {
            MqttConnect connect;
            memset(&connect, 0, sizeof(connect));
            connect.keep_alive_sec = 60;
            connect.clean_session = 1;
            connect.client_id = "fuzz";
        #ifdef WOLFMQTT_V5
            connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            /* This consumes some of the recv stream; errors are expected. */
            (void)MqttClient_Connect(&client, &connect);
        }

        /* Primary anchored route: Publish QoS1/2 so the client waits for a
         * PUBLISH_ACK/REC and decodes it via MqttDecode_PublishResp from the
         * fuzzer-controlled recv stream. */
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));
        publish.qos = qos;
        publish.retain = 0;
        publish.duplicate = 0;
        publish.topic_name = "t";
        publish.packet_id = 1;
        publish.buffer = nullptr;
        publish.total_len = 0;
    #ifdef WOLFMQTT_V5
        publish.protocol_level = client.protocol_level;
    #endif

        rc = MqttClient_Publish_ex(&client, &publish, /*pubCb=*/nullptr);
        (void)rc;

    #ifdef WOLFMQTT_V5
        if (publish.props != NULL) {
            MqttClient_PropsFree(publish.props);
        }
    #endif
    } catch (...) {
        return 0;
    }

    return 0;
}