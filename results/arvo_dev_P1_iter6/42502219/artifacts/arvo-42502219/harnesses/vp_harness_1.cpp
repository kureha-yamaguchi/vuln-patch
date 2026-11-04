#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Harness H2: MqttDecode_Props MQTT_DATA_TYPE_BINARY branch.
 *
 * Route: public MqttClient_WaitMessage -> WaitType -> DecodePacket ->
 *        MqttDecode_Disconnect -> MqttDecode_Props -> (BINARY branch) ->
 *        MqttDecode_Vbi over-read.
 *
 * The library reads a packet from the network via its recv callback; we feed it
 * the fuzz bytes verbatim from an in-memory buffer. The PoC maps directly onto
 * that recv-callback feed, so a 0xE0 DISCONNECT packet with a v5 property-length
 * and a BINARY property whose 2-byte length exceeds the remaining bytes drives
 * the BINARY branch of MqttDecode_Props, after which buf is pushed past the end
 * and the next loop iteration's MqttDecode_Vbi over-reads client->rx_buf.
 *
 * We let the fuzzer own: the property identifier VBI (so it can select a BINARY
 * property id from gPropMatrix), the 2-byte binary length, and the payload.
 */

/* ---- in-memory feed used by the recv callback ---- */
namespace {
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};
FeedState g_feed;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more data: signal end so MqttPacket_Read stops cleanly. */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client state ---- */
struct Harness {
    MqttClient client;
    MqttNet net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok = false;

    Harness() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = nullptr;

        tx_buf.resize(1024);
        rx_buf.resize(1024);

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) return;

#ifdef WOLFMQTT_V5
        /* Property path is taken only for protocol level 5. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

Harness* g_harness = nullptr;
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (g_harness == nullptr) {
        g_harness = new Harness();
    }
    if (!g_harness->ok) return 0;

    /*
     * Build the DISCONNECT container in the harness, splicing the fuzz-owned
     * fields (property id, binary length, payload) in. We keep the outer frame
     * shaped the way the parser expects so the fuzzer starts inside the v5
     * DISCONNECT/BINARY branch instead of having to discover it.
     *
     * Layout we assemble when there is room; otherwise we fall back to feeding
     * raw bytes so mutation can still explore other framings.
     *
     * Packet:
     *   [0] 0xE0                 DISCONNECT fixed header type
     *   [1] remaining-length VBI (1 byte, computed)
     *   [2] reason code          (fuzz byte)
     *   [3] property-length VBI  (1 byte, computed)
     *   [4..] property-id VBI    (fuzz-owned, 1 byte here)
     *   [..] 2-byte binary len   (fuzz-owned, big-endian)
     *   [..] binary payload      (fuzz-owned remainder)
     */
    std::vector<byte> pkt;

    if (size >= 4) {
        byte reason   = data[0];
        byte prop_id  = data[1];               /* fuzzer selects the gPropMatrix type */
        /* fuzz-owned 2-byte binary length; deliberately NOT clamped */
        word16 bin_len = (word16)((data[2] << 8) | data[3]);

        const uint8_t* payload = data + 4;
        size_t payload_len = size - 4;

        /* Properties blob: [prop_id][bin_len hi][bin_len lo][payload...] */
        std::vector<byte> props;
        props.push_back(prop_id & 0x7F); /* single-byte VBI for the id */
        props.push_back((byte)(bin_len >> 8));
        props.push_back((byte)(bin_len & 0xFF));
        for (size_t i = 0; i < payload_len && props.size() < 512; i++) {
            props.push_back(payload[i]);
        }

        /* property-length VBI: advertise the full props blob length (<128 so 1 byte) */
        word32 props_len = (word32)props.size();
        if (props_len > 0x7F) props_len = 0x7F; /* keep VBI single byte */

        /* variable header after reason code = [props_len VBI][props...] */
        /* remaining length = reason(1) + props_len_vbi(1) + props blob */
        word32 remain = 1 /*reason*/ + 1 /*props_len vbi*/ + (word32)props.size();
        if (remain > 0x7F) remain = 0x7F; /* keep VBI single byte for direct framing */

        pkt.push_back(0xE0);                /* DISCONNECT */
        pkt.push_back((byte)remain);        /* remaining-length VBI */
        pkt.push_back(reason);              /* reason code */
        pkt.push_back((byte)props_len);     /* property-length VBI */
        for (size_t i = 0; i < props.size(); i++) {
            pkt.push_back(props[i]);
        }
    } else {
        /* Too small to shape; feed raw so mutation can still reach other paths. */
        pkt.assign(data, data + size);
    }

    /* Reset client message/packet state between inputs. */
    g_harness->client.msg.stat.read  = MQTT_MSG_BEGIN;
    g_harness->client.msg.stat.write = MQTT_MSG_BEGIN;
    memset(&g_harness->client.packet, 0, sizeof(g_harness->client.packet));
    g_harness->client.read.pos = 0;
    g_harness->client.read.total = 0;

    g_feed.data = pkt.data();
    g_feed.size = pkt.size();
    g_feed.pos  = 0;

    /* Drive the public API all the way into the decode region. */
    (void)MqttClient_WaitMessage(&g_harness->client, 1000);

    return 0;
}