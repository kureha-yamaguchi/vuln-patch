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

#define MAX_TOPICS 50

/* ------------------------------------------------------------------------- */
/* Pre-pass helpers: harness-built PUBACK/PUBREC/PUBREL/PUBCOMP container     */
/* ------------------------------------------------------------------------- */

struct ScriptStream {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int script_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int script_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    ScriptStream* s = static_cast<ScriptStream*>(ctx);
    if (buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    if (s->pos >= s->len) return MQTT_CODE_ERROR_NETWORK;
    size_t n = s->len - s->pos;
    if (n > (size_t)buf_len) n = (size_t)buf_len;
    memcpy(buf, s->buf + s->pos, n);
    s->pos += n;
    return (int)n;
}

static int script_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int script_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static size_t put_vbi(uint8_t* out, uint32_t x) {
    size_t i = 0;
    do {
        uint8_t b = x % 128;
        x /= 128;
        if (x > 0) b |= 0x80;
        out[i++] = b;
    } while (x > 0 && i < 4);
    return i;
}

/* Build a pub-resp packet stream (PUBACK/PUBREC/PUBREL/PUBCOMP) whose
 * remaining-length / property-length fields are attacker-controlled, so the
 * V5 property decode path in MqttDecode_PublishResp can be driven past the
 * end of the rx buffer. The fuzzer owns the controlling bytes. */
static std::vector<uint8_t> build_pubresp_stream(fuzzing::datasource::Datasource& ds) {
    std::vector<uint8_t> pkt;
    uint8_t type_sel = ds.Get<uint8_t>() % 4;
    /* PUBACK=4, PUBREC=5, PUBREL=6, PUBCOMP=7 */
    uint8_t type = (uint8_t)(MQTT_PACKET_TYPE_PUBLISH_ACK + type_sel);
    uint8_t flags = ds.Get<uint8_t>() & 0x0F;
    /* PUBREL requires flag 0x02 per spec, but let the fuzzer vary it */
    uint8_t type_flags = (uint8_t)((type << 4) | flags);

    /* remaining length controlled by fuzzer */
    uint32_t remain = (uint32_t)(ds.Get<uint16_t>());

    pkt.push_back(type_flags);
    uint8_t vbi[4];
    size_t vbilen = put_vbi(vbi, remain);
    for (size_t i = 0; i < vbilen; i++) pkt.push_back(vbi[i]);

    /* packet id (2 bytes) */
    uint16_t pid = ds.Get<uint16_t>();
    pkt.push_back((uint8_t)(pid >> 8));
    pkt.push_back((uint8_t)(pid & 0xFF));

    /* reason code (V5) */
    pkt.push_back(ds.Get<uint8_t>());

    /* property length (V5) - attacker controlled varint */
    uint32_t proplen = (uint32_t)(ds.Get<uint16_t>());
    uint8_t pvbi[4];
    size_t plen = put_vbi(pvbi, proplen);
    for (size_t i = 0; i < plen; i++) pkt.push_back(pvbi[i]);

    /* raw property / tail bytes taken straight from fuzz input */
    try {
        auto tail = ds.GetData(0);
        for (size_t i = 0; i < tail.size() && pkt.size() < 4096; i++) {
            pkt.push_back(tail[i]);
        }
    } catch (...) { }

    return pkt;
}

/* ------------------------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    fuzzing::datasource::Datasource ds(data, size);

    /* Build the crafted pub-resp byte stream that the client's recv callback
     * will deliver as the "server" response. This is the fuzzer-controlled
     * container that steers MqttDecode_PublishResp. */
    std::vector<uint8_t> stream;
    try {
        stream = build_pubresp_stream(ds);
    } catch (...) {
        return 0;
    }
    if (stream.empty()) return 0;

    /* Allocate rx/tx buffers. Keep rx deliberately modest so that a declared
     * remaining-length / property-length exceeding it exercises the
     * unchecked-length assumption (root cause). */
    const int rx_buf_len = 128;
    const int tx_buf_len = 512;
    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);
    if (!rx_buf || !tx_buf) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    ScriptStream sstream;
    sstream.buf = stream.data();
    sstream.len = stream.size();
    sstream.pos = 0;

    net.connect = script_connect;
    net.read = script_recv;
    net.write = script_write;
    net.disconnect = script_disconnect;
    net.context = &sstream;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Make the client speak V5 so the property-length path in
     * MqttDecode_PublishResp is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ROUTE-IN (H3): drive a Publish at QoS1/QoS2 so the client enters
     * MqttClient_WaitType waiting for a PUBLISH_ACK / PUBLISH_REC, then our
     * recv callback feeds the crafted pub-resp into MqttClient_DecodePacket ->
     * MqttDecode_PublishResp. This reaches the crashing region through a
     * different public entry point (Publish) than the recorded PoC
     * (Unsubscribe). */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    std::string topic_name;
    std::string payload;
    try {
        topic_name = ds.Get<std::string>();
        payload = ds.Get<std::string>();
    } catch (...) { }
    if (topic_name.empty()) topic_name = "t";

    publish.stat = MQTT_MSG_BEGIN;
    publish.retain = 0;
    publish.duplicate = 0;
    /* QoS1 or QoS2 so a response is awaited */
    publish.qos = ((stream.size() & 1) == 0) ? MQTT_QOS_1 : MQTT_QOS_2;
    publish.topic_name = topic_name.c_str();
    publish.topic_name_len = (word16)topic_name.size();
    publish.packet_id = 1;
    publish.buffer = (byte*)payload.data();
    publish.total_len = (word32)payload.size();

    /* This call encodes a PUBLISH, "sends" it via script_write (no-op),
     * then waits for PUBACK/PUBREC which our script_recv supplies as the
     * fuzzer-crafted pub-resp packet. Decoding it drives the H3 site. */
    rc = MqttClient_Publish(&client, &publish);
    (void)rc;

    /* Sibling exploration: also drive a bare WaitType for a PUBLISH_REC via
     * Ping (a distinct public entry) reusing whatever bytes remain, so the
     * fuzzer gets a second route into DecodePacket on the same rx_buf. */
    sstream.pos = 0; /* replay the crafted stream */
    MqttPing ping;
    memset(&ping, 0, sizeof(ping));
    rc = MqttClient_Ping_ex(&client, &ping);
    (void)rc;

    free(rx_buf);
    free(tx_buf);
    return 0;
}