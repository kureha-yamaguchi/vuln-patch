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

/* H7 harness: QoS2 PUBREC/PUBREL re-entry via MqttClient_Publish_ex.
 * Mock transport returns successive fuzz-controlled packets; the publish
 * QoS2 state machine advances PUBLISH -> wait PUBREC -> encode PUBREL ->
 * wait PUBCOMP, re-decoding PublishResp with buf_len taken straight from
 * MqttPacket_Read. The fuzzer owns each packet's remaining-length /
 * property fields, so a declared length can exceed the allocated rx_buf. */

namespace {

class MockClient {
public:
    MqttClient client;
    MqttNet net;
    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;
    int tx_size = 0;
    int rx_size = 0;

    /* recv stream */
    const uint8_t* stream = nullptr;
    size_t stream_len = 0;
    size_t stream_pos = 0;

    int recv(uint8_t* buf, int buf_len) {
        if (buf_len <= 0) return 0;
        if (stream_pos >= stream_len) {
            /* Nothing left: signal error so state machine terminates. */
            return MQTT_CODE_ERROR_NETWORK;
        }
        size_t avail = stream_len - stream_pos;
        size_t n = (size_t)buf_len;
        if (n > avail) n = avail;
        memcpy(buf, stream + stream_pos, n);
        stream_pos += n;
        return (int)n;
    }

    int write(const uint8_t* buf, int buf_len) {
        (void)buf;
        /* pretend full write succeeded */
        return buf_len;
    }
};

static int mqtt_connect_cb(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}
static int mqtt_recv_cb(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)tmo;
    MockClient* m = static_cast<MockClient*>(ctx);
    return m->recv(buf, buf_len);
}
static int mqtt_write_cb(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)tmo;
    MockClient* m = static_cast<MockClient*>(ctx);
    return m->write(buf, buf_len);
}
static int mqtt_disconnect_cb(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /* Use the same datasource framing the reference harness uses so the
     * recorded PoC maps onto the same fields (buffer sizes carved first,
     * payload bytes streamed through recv). */
    fuzzing::datasource::Datasource ds(data, size);

    MockClient* m = new MockClient();
    memset(&m->client, 0, sizeof(m->client));
    memset(&m->net, 0, sizeof(m->net));

    bool netSet = false;
    bool clientInit = false;

    try {
        /* Carve rx/tx buffer sizes the same order the reference harness does:
         * it pulls sizes from the datasource, allocates, then streams the
         * remainder into recv. We clamp sizes to a sane, small-but-undersized
         * range so a fuzzer-declared remaining-length can exceed the buffer. */
        uint16_t rawRx = ds.Get<uint16_t>();
        uint16_t rawTx = ds.Get<uint16_t>();

        m->rx_size = (int)(rawRx % 512) + 2;   /* small rx buffer */
        m->tx_size = (int)(rawTx % 512) + 16;

        m->rx_buf = (uint8_t*)malloc(m->rx_size);
        m->tx_buf = (uint8_t*)malloc(m->tx_size);
        if (m->rx_buf == nullptr || m->tx_buf == nullptr) {
            throw std::bad_alloc();
        }
        memset(m->rx_buf, 0, m->rx_size);
        memset(m->tx_buf, 0, m->tx_size);

        /* Everything left in the datasource becomes the recv stream. This is
         * the exact "remaining bytes fed to recv" mapping the reference
         * harness uses, so the PoC's packet bytes still arrive at
         * MqttPacket_Read / MqttClient_DecodePacket unmodified. */
        std::vector<uint8_t> payload;
        try {
            payload = ds.GetData(0);
        } catch (...) {
            /* fall back to raw tail if GetData form differs */
        }

        static std::vector<uint8_t> streamStore;
        streamStore = payload;
        m->stream = streamStore.data();
        m->stream_len = streamStore.size();
        m->stream_pos = 0;

        /* Set up net callbacks */
        m->net.connect = mqtt_connect_cb;
        m->net.read = mqtt_recv_cb;
        m->net.write = mqtt_write_cb;
        m->net.disconnect = mqtt_disconnect_cb;
        m->net.context = m;
        netSet = true;

        int rc = MqttClient_Init(&m->client, &m->net, NULL,
                                 m->tx_buf, m->tx_size,
                                 m->rx_buf, m->rx_size,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            throw std::runtime_error("init failed");
        }
        clientInit = true;

    #ifdef WOLFMQTT_V5
        m->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif

        /* Pretend we are already connected so Publish proceeds straight to
         * encode + wait, without needing a CONNACK exchange. */
        m->client.flags = 0;

        /* ---- H7 route: QoS2 publish -> PUBREC/PUBREL re-entry ----
         * Drive MqttClient_Publish_ex with QoS2. The publish state machine
         * will encode the PUBLISH, then enter MqttClient_WaitType expecting a
         * PUBREC; recv delivers the first fuzz packet. After decoding PUBREC
         * it encodes PUBREL and waits again for PUBCOMP, delivering the next
         * fuzz packet. Each decode funnels through MqttClient_DecodePacket ->
         * MqttDecode_PublishResp with buf_len taken from MqttPacket_Read,
         * which is where an attacker-declared length overruns rx_buf. */
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));

        std::string topic = "t";
        publish.topic_name = topic.c_str();
        publish.topic_name_len = (word16)topic.size();
        publish.qos = MQTT_QOS_2;      /* the QoS2 flow, the H7 target */
        publish.retain = 0;
        publish.duplicate = 0;
        publish.packet_id = 1;

        static std::vector<uint8_t> pubPayload;
        pubPayload.assign(4, 0x5A);
        publish.buffer = pubPayload.data();
        publish.buffer_len = (word32)pubPayload.size();
        publish.total_len = publish.buffer_len;
    #ifdef WOLFMQTT_V5
        publish.protocol_level = m->client.protocol_level;
    #endif

        /* The anchored call: this walks the QoS2 state machine and re-enters
         * the decode path on each wait, feeding the fuzz-controlled packets. */
        (void)MqttClient_Publish_ex(&m->client, &publish, NULL);

    #ifdef WOLFMQTT_V5
        if (publish.props != NULL) {
            MqttClient_PropsFree(publish.props);
        }
        if (publish.resp.props != NULL) {
            MqttClient_PropsFree(publish.resp.props);
        }
    #endif

    } catch (...) {
        /* datasource ran out / allocation failure: clean up and exit */
    }

    /* Teardown */
    if (netSet) {
        m->net.context = m; /* keep valid for any final calls */
    }
    if (m->tx_buf) free(m->tx_buf);
    if (m->rx_buf) free(m->rx_buf);
    delete m;

    return 0;
}