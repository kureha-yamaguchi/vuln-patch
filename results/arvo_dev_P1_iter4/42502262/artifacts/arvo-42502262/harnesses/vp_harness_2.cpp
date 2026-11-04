#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Harness probing H2: MqttClient_HandlePacket -> MqttDecode_Publish via the
 * public receive path (MqttClient_WaitMessage_ex). The mock transport feeds
 * fuzz-derived bytes into a deliberately small rx_buf so that a PUBLISH packet
 * declaring a remaining-length / topic-length larger than the allocation
 * overflows the buffer in the same way the recorded PoC does for the
 * UNSUBSCRIBE_ACK path. We keep the reference harness's byte-to-API mapping:
 * the fuzz bytes are consumed via a Datasource and delivered verbatim through
 * recv(), exactly as the original fuzzer does. */

namespace {

class Harness {
public:
    MqttClient client;
    MqttNet net;

    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;
    int tx_size = 0;
    int rx_size = 0;

    /* The pool of bytes the mock transport will deliver to recv(). */
    std::vector<uint8_t> feed;
    size_t feed_pos = 0;

    int recv(byte* buf, int buf_len) {
        if (buf_len <= 0) return 0;
        if (feed_pos >= feed.size()) {
            /* nothing left to deliver -> emulate error to unwind cleanly */
            return MQTT_CODE_ERROR_NETWORK;
        }
        int avail = (int)(feed.size() - feed_pos);
        int n = (buf_len < avail) ? buf_len : avail;
        memcpy(buf, feed.data() + feed_pos, (size_t)n);
        feed_pos += (size_t)n;
        return n;
    }

    int write(const byte* buf, int buf_len) {
        (void)buf;
        /* pretend everything was written */
        return buf_len;
    }
};

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (!h) return MQTT_CODE_ERROR_NETWORK;
    return h->recv(buf, buf_len);
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (!h) return buf_len;
    return h->write(buf, buf_len);
}

int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /* Keep the reference harness's byte consumption model: a Datasource over
     * the raw PoC bytes. We pull a small amount of control state off the front
     * (the sizes that shape the under-sized rx_buf) and feed the remainder to
     * the transport verbatim, which is the mapping the reference harness uses. */
    fuzzing::datasource::Datasource ds(data, size);

    Harness h;
    memset(&h.client, 0, sizeof(h.client));
    memset(&h.net, 0, sizeof(h.net));

    /* Carve buffer sizes from the fuzz input. Give libFuzzer the whole range
     * for rx_size so it can drive rx_buf smaller than the declared packet
     * length -- that is the controlling field for this root cause. Do NOT clamp
     * to a "safe" size. */
    size_t rx_size = 0;
    size_t tx_size = 0;
    try {
        /* 8..263 for tx (large enough to encode an ack) */
        tx_size = 8 + (ds.Get<uint8_t>());
        /* rx deliberately small and fuzzer-owned: 2..257 */
        rx_size = 2 + (ds.Get<uint8_t>());
    } catch (...) {
        return 0;
    }

    h.tx_size = (int)tx_size;
    h.rx_size = (int)rx_size;
    h.tx_buf = (uint8_t*)malloc(tx_size);
    h.rx_buf = (uint8_t*)malloc(rx_size);
    if (!h.tx_buf || !h.rx_buf) {
        free(h.tx_buf);
        free(h.rx_buf);
        return 0;
    }

    /* Build the feed stream: ensure the library takes the PUBLISH branch by
     * emitting a PUBLISH fixed-header first byte (0x30 | QoS<<1), then splice
     * the remaining fuzz bytes (the PoC payload) into the body -- the
     * remaining-length varint, topic length and payload are all fuzzer-owned.
     * The remainder of the Datasource is delivered verbatim, preserving the
     * PoC's byte-to-API mapping for everything after our small control prefix. */
    try {
        /* grab a byte for the fixed-header flags (QoS etc.) so the fuzzer can
         * select QoS>0 to drive the response-encode path */
        uint8_t flags = ds.Get<uint8_t>();
        uint8_t type_flags = (uint8_t)((MQTT_PACKET_TYPE_PUBLISH << 4) |
                                       (flags & 0x0F));
        h.feed.push_back(type_flags);

        /* remaining bytes from the datasource become the packet body
         * (remaining-length varint + topic len + topic + payload), untouched */
        std::string rest = ds.GetData(0);
        h.feed.insert(h.feed.end(), rest.begin(), rest.end());
    } catch (...) {
        /* if the datasource is exhausted, fall back to the raw tail so the
         * PoC bytes still reach recv() verbatim */
        if (size > 2) {
            h.feed.clear();
            uint8_t type_flags = (uint8_t)((MQTT_PACKET_TYPE_PUBLISH << 4));
            h.feed.push_back(type_flags);
            h.feed.insert(h.feed.end(), data + 2, data + size);
        }
    }

    if (h.feed.empty()) {
        free(h.tx_buf);
        free(h.rx_buf);
        return 0;
    }

    /* Initialise network callbacks */
    h.net.connect = mqtt_connect;
    h.net.read = mqtt_recv;
    h.net.write = mqtt_write;
    h.net.disconnect = mqtt_disconnect;
    h.net.context = &h;

    int rc = MqttClient_Init(&h.client, &h.net, NULL,
                             h.tx_buf, h.tx_size,
                             h.rx_buf, h.rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(h.tx_buf);
        free(h.rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* exercise the V5 property decode paths too */
    h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the PUBLISH receive path through the public API. This funnels into
     * MqttClient_WaitType -> MqttPacket_Read -> MqttClient_DecodePacket ->
     * (PUBLISH branch) MqttClient_HandlePacket -> MqttDecode_Publish, which is
     * the H2 sibling site: a declared length exceeding the (small) rx_buf
     * overflows the same allocation as the PoC. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    (void)MqttClient_WaitMessage_ex(&h.client, &msg, 100);

    /* Second entry: re-drive via the generic WaitMessage to exercise the
     * re-entrant / READ_PAYLOAD state funnel with whatever bytes remain. */
    h.feed_pos = 0; /* replay the same stream through the other entry */
    memset(&msg, 0, sizeof(msg));
    (void)MqttClient_WaitMessage(&h.client, 100);

#ifdef WOLFMQTT_V5
    /* free any props the decoders may have attached to avoid leaks; the
     * library owns the buffers themselves, so only free prop lists. */
    if (msg.publish.props != NULL) {
        MqttClient_PropsFree(msg.publish.props);
    }
#endif

    /* We own tx_buf/rx_buf; the client keeps pointers but we are done with the
     * client instance, so release our allocations. */
    free(h.tx_buf);
    free(h.rx_buf);

    return 0;
}