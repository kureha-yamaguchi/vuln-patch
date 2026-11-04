#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- fuzzer-controlled recv/write stream ---------------------------------- */
namespace {

struct Harness {
    const uint8_t* data;
    size_t size;
    size_t pos;

    uint8_t* tx_buf;
    uint8_t* rx_buf;
    int tx_size;
    int rx_size;

    MqttClient client;
    MqttNet    net;
};

/* Feed remaining fuzz bytes into the library's read path. This mirrors the
 * reference harness's mqtt_recv: whatever the library asks for, it gets from
 * the fuzz stream (truncated to what remains). */
int harness_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (h->pos < h->size) ? (h->size - h->pos) : 0;
    if (avail == 0) {
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> fail read cleanly */
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, h->data + h->pos, n);
    h->pos += n;
    return (int)n;
}

int harness_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the full packet was written so the client proceeds to WaitType. */
    return buf_len;
}

int harness_connect(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int harness_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- small carve helpers -------------------------------------------------- */

uint8_t take_u8(const uint8_t*& p, const uint8_t* end) {
    if (p >= end) return 0;
    return *p++;
}

uint16_t take_u16(const uint8_t*& p, const uint8_t* end) {
    uint16_t v = (uint16_t)(take_u8(p, end) << 8);
    v |= take_u8(p, end);
    return v;
}

} /* namespace */

/* -------------------------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /* Carve a tiny control header from the front, then let the REST of the
     * input be the recv stream. This keeps the PoC's bytes-to-API mapping
     * intact: the bulk of (data,size) flows verbatim through recv() the same
     * way the reference harness feeds its datasource, so the seed stays valid. */
    const uint8_t* p = data;
    const uint8_t* end = data + size;

    uint8_t  mode      = take_u8(p, end);               /* which entry path   */
    uint16_t packet_id = take_u16(p, end);              /* packet id          */
    /* rx buffer size: deliberately small & fuzzer-controlled, so a decode that
     * trusts a larger claimed remaining-length overruns it (the root cause). */
    uint16_t rx_sz_raw = take_u16(p, end);
    uint8_t  topic_len = take_u8(p, end);

    Harness* h = (Harness*)calloc(1, sizeof(Harness));
    if (h == nullptr) {
        return 0;
    }

    /* The remaining bytes are the network stream. */
    h->data = p;
    h->size = (size_t)(end - p);
    h->pos  = 0;

    /* Allocate buffers. rx_size kept in a modest range but variable, matching
     * the reference harness where rx_size is fuzzer-derived; this is the
     * allocation whose bound MqttClient_DecodePacket may violate. */
    int rx_size = (int)(rx_sz_raw % 512) + MQTT_PACKET_HEADER_MIN_SIZE;
    int tx_size = 1024;

    h->rx_size = rx_size;
    h->tx_size = tx_size;
    h->rx_buf  = (uint8_t*)malloc((size_t)rx_size);
    h->tx_buf  = (uint8_t*)malloc((size_t)tx_size);
    if (h->rx_buf == nullptr || h->tx_buf == nullptr) {
        free(h->rx_buf);
        free(h->tx_buf);
        free(h);
        return 0;
    }

    /* Net callbacks */
    memset(&h->net, 0, sizeof(h->net));
    h->net.connect    = harness_connect;
    h->net.read       = harness_recv;
    h->net.write      = harness_write;
    h->net.disconnect = harness_disconnect;
    h->net.context    = h;

    /* Initialize the client with the fuzzer-controlled rx buffer. */
    int rc = MqttClient_Init(&h->client, &h->net, NULL,
                             h->tx_buf, h->tx_size,
                             h->rx_buf, h->rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(h->rx_buf);
        free(h->tx_buf);
        free(h);
        return 0;
    }

#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a topic string from fuzz-derived length, drawn from the stream. */
    std::string topic;
    {
        size_t tl = topic_len % 64;
        for (size_t i = 0; i < tl && h->pos < h->size; i++) {
            char c = (char)h->data[h->pos++];
            if (c == '\0') c = 'a';
            topic.push_back(c);
        }
        if (topic.empty()) topic = "t";
    }

    /* Choose an entry point. The anchor/original crash path is Unsubscribe;
     * the siblings exercise the SAME WaitType -> HandlePacket -> DecodePacket
     * region through different public entry functions and different wait types,
     * which is exactly where a fix that only hardened one caller would leak. */
    switch (mode % 6) {
        case 0: {
            /* ANCHOR: the original crash path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = topic.c_str();
            t.qos = MQTT_QOS_0;
            unsub.packet_id   = packet_id;
            unsub.topic_count = 1;
            unsub.topics      = &t;
            (void)MqttClient_Unsubscribe(&h->client, &unsub);
            break;
        }
        case 1: {
            /* SIBLING: Subscribe -> WaitType(SUBSCRIBE_ACK) -> DecodePacket. */
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = topic.c_str();
            t.qos = MQTT_QOS_1;
            sub.packet_id   = packet_id;
            sub.topic_count = 1;
            sub.topics      = &t;
            (void)MqttClient_Subscribe(&h->client, &sub);
            break;
        }
        case 2: {
            /* SIBLING: Ping -> WaitType(PING_RESP) -> DecodePacket. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&h->client, &ping);
            break;
        }
        case 3: {
            /* SIBLING: Publish -> WaitType(PUBLISH_ACK/REC) -> DecodePacket.
             * QoS != 0 so the client waits for an ack to decode. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id   = packet_id;
            pub.topic_name  = topic.c_str();
            pub.qos         = MQTT_QOS_1;
            pub.total_len   = 0;
            pub.buffer      = NULL;
            pub.buffer_len  = 0;
            (void)MqttClient_Publish_ex(&h->client, &pub, NULL);
            break;
        }
        case 4: {
            /* SIBLING: WaitMessage -> WaitType(ANY) -> HandlePacket ->
             * DecodePacket. This path decodes whatever packet type the
             * stream claims, exercising the PUBLISH / PUBLISH_RESP arms of
             * DecodePacket the Unsubscribe path never reaches. */
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            (void)MqttClient_WaitMessage_ex(&h->client, &msg, 1000);
            break;
        }
        default: {
#ifdef WOLFMQTT_V5
            /* SIBLING: Auth -> WaitType(AUTH) -> DecodePacket. */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&h->client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&h->client, &ping);
#endif
            break;
        }
    }

    /* ---- Metamorphic / invariant oracle ----------------------------------
     * Root-cause invariant: MqttClient_DecodePacket must never report a
     * decoded length larger than the rx buffer it was handed. After the call
     * chain, client->packet.buf_len is the length DecodePacket operated on.
     * If the library ever set buf_len beyond the real rx allocation, that is
     * precisely the state that produces the heap-buffer-overflow WRITE, even
     * if ASan happened not to fire on this particular layout. Report it so a
     * fix that merely masks the symptom is still caught. */
    if (h->client.packet.buf_len > (word32)h->rx_size) {
        fprintf(stderr,
            "[oracle:rxbuf-overrun] packet.buf_len=%u exceeds rx_buf_len=%d\n",
            (unsigned)h->client.packet.buf_len, h->rx_size);
        std::abort();
    }

    free(h->rx_buf);
    free(h->tx_buf);
    free(h);
    return 0;
}