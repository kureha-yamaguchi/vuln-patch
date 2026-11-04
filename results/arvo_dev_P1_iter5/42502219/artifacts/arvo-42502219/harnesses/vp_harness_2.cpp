#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H2: MqttDecode_PublishResp (MQTT v5 PUBACK/PUBREC/PUBREL/PUBCOMP with props)
 *
 * Route:
 *   MqttClient_WaitMessage -> WaitMessage_ex -> WaitType -> DecodePacket
 *     (MQTT_PACKET_TYPE_PUBLISH_ACK/REC/REL/COMP) -> MqttDecode_PublishResp
 *     -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * We feed the fuzzer bytes into the client's rx path via a custom MqttNet recv
 * callback, exactly like the reference harness does, and splice the fuzz bytes
 * into the PUBLISH_RESP container. The first byte selects the resp type
 * (ACK/REC/REL/COMP), and the rest of the bytes (remaining-length VBI, packet
 * id, reason code, props_len VBI, property bytes) are owned by the fuzzer so it
 * can drive props_len / property data past the real end of the buffer.
 */

namespace {

/* Feed buffer: raw fuzz bytes handed to the library via the recv callback. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedState g_feed = { nullptr, 0, 0 };

/* Network callbacks -------------------------------------------------------- */

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more data: signal an error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Single, process-lifetime client ----------------------------------------- */

struct ClientHolder {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf = nullptr;
    byte*      rx_buf = nullptr;
    int        buf_sz = 4096;
    bool       ok = false;

    ClientHolder() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = net_connect;
        net.read    = net_recv;
        net.write   = net_write;
        net.disconnect = net_disconnect;
        net.context = nullptr;

        tx_buf = (byte*)malloc(buf_sz);
        rx_buf = (byte*)malloc(buf_sz);
        if (tx_buf == nullptr || rx_buf == nullptr) {
            return;
        }

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf, buf_sz, rx_buf, buf_sz, 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return;
        }

#ifdef WOLFMQTT_V5
        /* Force v5 so property parsing (and MqttDecode_Props) is taken. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

ClientHolder* get_holder() {
    static ClientHolder* holder = new ClientHolder();
    return holder;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ClientHolder* h = get_holder();
    if (h == nullptr || !h->ok) {
        return 0;
    }

    if (size < 2) {
        return 0;
    }

    /* Select one of the four PUBLISH_RESP packet types from the first byte. */
    static const byte resp_types[4] = {
        MQTT_PACKET_TYPE_PUBLISH_ACK,
        MQTT_PACKET_TYPE_PUBLISH_REC,
        MQTT_PACKET_TYPE_PUBLISH_REL,
        MQTT_PACKET_TYPE_PUBLISH_COMP,
    };
    byte pkt_type = resp_types[data[0] & 0x03];

    /*
     * Build the wire packet in a scratch buffer:
     *   [0] fixed-header type/flags byte (type << 4)
     *   [1..] remaining-length VBI + body, taken straight from the fuzz bytes.
     *
     * The fuzzer owns the remaining-length VBI and the entire body (packet id,
     * reason code, props_len VBI, property identifier/data bytes), so it can
     * drive props_len / property length prefixes beyond the real buffer end and
     * exercise the wrapped buf_len handed to MqttDecode_Vbi inside Props.
     */
    size_t body_len = size - 1;                 /* everything after selector  */
    size_t pkt_len  = 1 + body_len;             /* 1 header byte + body       */

    /* Keep within rx buffer; the library reads from rx_buf of size buf_sz. */
    if (pkt_len > (size_t)h->buf_sz) {
        pkt_len  = (size_t)h->buf_sz;
        body_len = pkt_len - 1;
    }

    byte* wire = (byte*)malloc(pkt_len);
    if (wire == nullptr) {
        return 0;
    }

    /* Fixed header type/flags. For PUBLISH_REL, MQTT mandates flags=0x02, but
     * we deliberately let the fuzzer control nothing here except the type so
     * that DecodePacket routes to MqttDecode_PublishResp. */
    wire[0] = (byte)(pkt_type << 4);
    if (pkt_type == MQTT_PACKET_TYPE_PUBLISH_REL) {
        wire[0] |= 0x02;
    }
    memcpy(wire + 1, data + 1, body_len);

    /* Point the feed state at the crafted wire packet. */
    g_feed.data = wire;
    g_feed.size = pkt_len;
    g_feed.pos  = 0;

    /* Reset per-call client/message state so each input starts clean. */
    MqttClient_CancelMessage(&h->client, nullptr);
    memset(&h->client.msg, 0, sizeof(h->client.msg));
    h->client.packet.stat = MQTT_PK_BEGIN;
    h->client.packet.buf_len = 0;
    h->client.read.pos = 0;
    h->client.read.len = 0;

    /* Drive the public API: this walks WaitMessage -> WaitType ->
     * DecodePacket -> MqttDecode_PublishResp -> MqttDecode_Props ->
     * MqttDecode_Vbi for the PUBLISH_RESP packet we just synthesized. */
    (void)MqttClient_WaitMessage(&h->client, 100);

    free(wire);
    g_feed.data = nullptr;
    g_feed.size = 0;
    g_feed.pos  = 0;

    return 0;
}