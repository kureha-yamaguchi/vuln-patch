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
 * H4: MqttDecode_Publish — MQTT v5 PUBLISH (type 0x30, QoS bits set for a
 * packet id) -> MqttClient_DecodePacket -> MqttDecode_Publish ->
 * MqttDecode_Props -> MqttDecode_Vbi over-read.
 *
 * Route taken that no accepted harness takes:
 *   MqttClient_Subscribe -> MqttClient_WaitType (waits for a SUBACK but the
 *   fake network delivers a crafted PUBLISH, which DecodePacket routes to
 *   MqttDecode_Publish). This drives the fuzzed bytes through the PUBLISH
 *   decode path (MqttDecode_Publish), the property-length VBI and
 *   MqttDecode_Props, all of which share the unchecked buf_len arithmetic.
 *
 * The harness builds the v5 PUBLISH container itself (fixed header + topic +
 * packet id + property-length VBI) and splices the fuzzed bytes into the
 * topic-length, property-length and property fields so the fuzzer starts
 * inside the right dialect.
 */

/* ---- Fake network buffer: holds the bytes we feed MqttPacket_Read ---- */
namespace {

struct FakeNet {
    const uint8_t* buf = nullptr;
    size_t len = 0;
    size_t off = 0;
};

FakeNet g_net;

int fake_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

int fake_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    size_t avail = (g_net.off < g_net.len) ? (g_net.len - g_net.off) : 0;
    if (avail == 0) {
        /* Nothing left: signal a read error to break out cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_net.buf + g_net.off, n);
    g_net.off += n;
    return (int)n;
}

int fake_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* Pretend everything was written so encode paths succeed. */
    return buf_len;
}

int fake_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- Static library objects: initialised once ---- */
bool          g_inited = false;
MqttClient    g_client;
MqttNet       g_net_cfg;
std::vector<byte> g_tx;
std::vector<byte> g_rx;

bool EnsureInit() {
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net_cfg, 0, sizeof(g_net_cfg));

    g_net_cfg.connect = fake_connect;
    g_net_cfg.read    = fake_recv;
    g_net_cfg.write   = fake_write;
    g_net_cfg.disconnect = fake_disconnect;
    g_net_cfg.context = &g_client;

    /* Allocate the rx/tx buffers that bound the over-read region. */
    g_tx.assign(1024, 0);
    g_rx.assign(1024, 0);

    int rc = MqttClient_Init(&g_client, &g_net_cfg, NULL,
                             g_tx.data(), (int)g_tx.size(),
                             g_rx.data(), (int)g_rx.size(),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    /* Take the v5 property path. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

/* Append a Variable Byte Integer (same encoding MQTT uses). */
void AppendVbi(std::vector<byte>& v, word32 x) {
    do {
        byte e = (byte)(x & 0x7F);
        x >>= 7;
        if (x > 0) e |= 0x80;
        v.push_back(e);
    } while (x > 0);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!EnsureInit()) return 0;
    if (size < 4) return 0;

    /*
     * Carve controlling fields directly from the fuzz bytes. Give libFuzzer
     * the whole range of each — do NOT clamp to "safe" values, since the
     * whole point is to let these desync buf from buf_len inside the v5
     * PUBLISH / property decode.
     */
    size_t pos = 0;

    /* QoS selector in the fixed-header flags: 0..2 -> QoS 0/1/2. We pick a
     * value that sets the QoS bits so a packet id is parsed (feeds extra
     * desync before the property VBI). */
    byte qos_bits = (byte)((data[pos++] % 3) << 1); /* 0,2,4 */

    /* 2-byte topic length — attacker controlled, may exceed real topic. */
    word16 topic_len = (word16)(((word16)data[pos] << 8) | data[pos + 1]);
    pos += 2;

    /* Remainder of the fuzz input is the "variable header + payload" body:
     * we place the real topic bytes, packet id and property region out of it,
     * but we also honour the attacker-chosen topic_len in the on-wire field. */
    const uint8_t* body = data + pos;
    size_t body_len = size - pos;

    /*
     * Build the variable part of the PUBLISH:
     *   [2-byte topic length][topic bytes]
     *   [2-byte packet id]            (present because QoS>0)
     *   [property-length VBI][property bytes]
     *
     * We put the attacker-controlled topic_len in the length field, but only
     * copy as many real topic bytes as we actually have; this lets the
     * decoder's topic-length trust desynchronise buf from buf_len.
     */
    std::vector<byte> var;

    /* topic length field (attacker controlled) */
    var.push_back((byte)(topic_len >> 8));
    var.push_back((byte)(topic_len & 0xFF));

    /* real topic bytes: take up to half the remaining body */
    size_t topic_take = 0;
    if (body_len > 0) {
        topic_take = body_len / 2;
        var.insert(var.end(), body, body + topic_take);
    }

    /* packet id (present because QoS bits set) */
    if (body_len >= topic_take + 2) {
        var.push_back(body[topic_take]);
        var.push_back(body[topic_take + 1]);
        topic_take += 2;
    } else {
        var.push_back(0x00);
        var.push_back(0x01);
    }

    /* The remainder becomes the v5 property region: first a property-length
     * VBI carved from fuzz bytes, then the property bytes. Both are fully
     * attacker controlled so the property-length and per-property lengths can
     * exceed the real buffer. */
    size_t prop_src_off = topic_take;
    word32 prop_len_field;
    if (body_len > prop_src_off) {
        /* Use a fuzz byte as the low part of property-length, but also let the
         * raw remaining count influence it so mutations drive both. */
        prop_len_field = (word32)body[prop_src_off];
        /* Let higher bytes extend it when available (controlled over-length). */
        if (body_len > prop_src_off + 1)
            prop_len_field |= ((word32)body[prop_src_off + 1] << 7);
        prop_src_off += 1;
    } else {
        prop_len_field = 0;
    }

    /* Append the property-length VBI. */
    AppendVbi(var, prop_len_field);

    /* Append the remaining fuzz bytes as the raw property bytes. */
    if (body_len > prop_src_off) {
        var.insert(var.end(), body + prop_src_off, body + body_len);
    }

    /* Now wrap with the fixed header: type 0x30 | qos bits, then remaining
     * length VBI = var.size(). */
    std::vector<byte> pkt;
    pkt.push_back((byte)(0x30 | qos_bits));
    AppendVbi(pkt, (word32)var.size());
    pkt.insert(pkt.end(), var.begin(), var.end());

    /* Install this as the fake network payload. */
    g_net.buf = pkt.data();
    g_net.len = pkt.size();
    g_net.off = 0;

    /* Reset client message/packet state so WaitType starts fresh. */
    g_client.msg.stat.read = MQTT_MSG_BEGIN;
    g_client.msgSNCtx.msg = NULL; /* harmless if unused */
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.total = 0;

    /*
     * ROUTE-IN that no accepted harness uses: MqttClient_Subscribe.
     * It encodes a SUBSCRIBE (fake_write swallows it) then enters
     * MqttClient_WaitType waiting for SUBACK — but the fake network delivers
     * our crafted PUBLISH, so DecodePacket dispatches to MqttDecode_Publish
     * and the v5 property path. This drives the fuzzed bytes through the
     * PUBLISH decode before any known crash site.
     */
    MqttSubscribe sub;
    memset(&sub, 0, sizeof(sub));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    sub.packet_id = 0x0001;
    sub.topic_count = 1;
    sub.topics = &topic;

    (void)MqttClient_Subscribe(&g_client, &sub);

    /* Also exercise the generic wait path on the same crafted input (the
     * anchor route the PoC was shaped for), with fresh network bytes. */
    g_net.off = 0;
    g_client.msg.stat.read = MQTT_MSG_BEGIN;
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.total = 0;

    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* Free any properties the decode may have attached, if present. */
#ifdef WOLFMQTT_V5
    if (sub.props) {
        MqttProps_Free(sub.props);
        sub.props = NULL;
    }
    if (g_client.msg.publish.props) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = NULL;
    }
#endif

    return 0;
}