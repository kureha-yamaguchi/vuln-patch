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

/* ---- Minimal recv/write backing store, matching the reference harness idea:
       the fuzzer bytes become the incoming network stream fed to MqttPacket_Read,
       which drives MqttClient_DecodePacket -> MqttDecode_PublishResp. ---- */

namespace {

struct RecvCtx {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int my_connect(void* context, const char* host, word16 port,
                      int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    RecvCtx* c = static_cast<RecvCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->pos >= c->len) {
        /* Nothing left: emulate a closed/errored socket so loops terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->len - c->pos;
    size_t n = (static_cast<size_t>(buf_len) < avail)
                   ? static_cast<size_t>(buf_len)
                   : avail;
    memcpy(buf, c->buf + c->pos, n);
    c->pos += n;
    return static_cast<int>(n);
}

static int my_write(void* context, const byte* buf, int buf_len,
                    int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to the wait phase. */
    return buf_len;
}

static int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few bytes for scaffolding selection and a non-empty recv stream. */
    if (size < 4) {
        return 0;
    }

    /* Carve a tiny prefix to control the Publish scaffold (QoS, packet id,
       topic length). Give the fuzzer the whole range on the controlling
       fields - do NOT clamp qos/packet_id to "safe" values. The remaining
       bytes become the incoming network stream, just like the reference
       harness's recv() feeds fuzzer bytes into MqttPacket_Read. */
    const uint8_t sel = data[0];
    const uint16_t pkt_id =
        static_cast<uint16_t>((static_cast<uint16_t>(data[1]) << 8) | data[2]);

    /* The recv stream is the remainder of the input, verbatim. This is the
       same byte-to-API mapping the reference harness uses for recv: no length
       prefix, no re-encoding - the PoC bytes flow straight to the decoder. */
    const uint8_t* stream = data + 3;
    size_t stream_len = size - 3;

    /* Buffers owned by this harness; the client must not outlive them. */
    static const int kTxBufLen = 1024;
    static const int kRxBufLen = 1024;

    std::vector<byte> tx_buf(kTxBufLen, 0);
    std::vector<byte> rx_buf(kRxBufLen, 0);

    RecvCtx rctx;
    rctx.buf = stream;
    rctx.len = stream_len;
    rctx.pos = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = my_connect;
    net.read = my_recv;
    net.write = my_write;
    net.disconnect = my_disconnect;
    net.context = &rctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc;

    try {
        rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), kTxBufLen,
                             rx_buf.data(), kRxBufLen,
                             /*cmd_timeout_ms*/ 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise both the pre-V5 and V5 decode branches of MqttDecode_PublishResp
       depending on a fuzzer bit, so the reason-code / property-length parsing
       is reachable too. */
    client.protocol_level = (sel & 0x80) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                         : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Build the Publish scaffold. QoS taken straight from the fuzzer: for
       QoS1 the client waits for PUBLISH_ACK, for QoS2 it waits for PUBLISH_REC.
       Either way HandlePacket -> DecodePacket -> MqttDecode_PublishResp runs on
       our fuzzed recv stream. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    std::string topic = "t";      /* short, valid topic so encode succeeds */
    publish.topic_name = topic.c_str();

    switch (sel % 3) {
        case 0: publish.qos = MQTT_QOS_1; break;  /* -> PUBLISH_ACK path */
        case 1: publish.qos = MQTT_QOS_2; break;  /* -> PUBLISH_REC path */
        default: publish.qos = MQTT_QOS_2; break;
    }

    publish.packet_id = pkt_id;
    publish.retain = (sel & 0x01) ? 1 : 0;
    publish.duplicate = (sel & 0x02) ? 1 : 0;

    /* Tiny payload so MqttEncode_Publish succeeds and we reach the wait phase. */
    static byte payload[1];
    payload[0] = sel;
    publish.buffer = payload;
    publish.total_len = 1;

#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    /* NEW ROUTE: drive MqttClient_Publish_ex (QoS1/2) so the client sends the
       PUBLISH and then calls MqttClient_WaitType waiting for PUBLISH_ACK/REC.
       WaitType reads our fuzzed stream via MqttPacket_Read and hands it to
       MqttClient_DecodePacket, which - for a PUBLISH_ACK/REC/REL/COMP type
       nibble in the first stream byte - invokes MqttDecode_PublishResp with
       rx_len = bytes actually read. A declared field length larger than that
       read length triggers the same trusted-length overflow (H4). */
    try {
        rc = MqttClient_Publish_ex(&client, &publish, /*pubCb*/ nullptr);
        (void)rc;
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Any properties the decoder allocated on the response hang off the
       publish resp object; release them the way the library's own code does,
       exercising the same cleanup path (MqttProps_Free) without double-freeing
       anything the library still owns. */
    try {
        if (publish.resp.props != nullptr) {
            MqttClient_PropsFree(publish.resp.props);
            publish.resp.props = nullptr;
        }
    } catch (...) {
        return 0;
    }
#endif

    return 0;
}