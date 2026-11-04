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

/* Mock transport that streams fuzz bytes to the client's receive path.
 * Mirrors the reference harness: recv() returns bytes from the fuzz buffer,
 * write() swallows output. The rx_buf is deliberately a modest, fixed size
 * (as the reference harness allocates one) so a declared remaining-length
 * larger than it overflows the heap allocation -- the root cause. */

namespace {

struct FuzzCtx {
    const uint8_t* recv_data = nullptr;
    size_t recv_size = 0;
    size_t recv_pos = 0;
};

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->recv_pos >= c->recv_size) {
        /* No more data; signal a network error so the state machine stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->recv_size - c->recv_pos;
    int n = (static_cast<size_t>(buf_len) <= avail) ? buf_len
                                                    : static_cast<int>(avail);
    memcpy(buf, c->recv_data + c->recv_pos, (size_t)n);
    c->recv_pos += (size_t)n;
    return n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we sent everything so the send path proceeds to WaitType. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Use the project's datasource exactly like the reference harness, so the
     * recorded PoC's byte layout stays valid. The first bytes are consumed to
     * drive topic/packet-id generation; the remaining bytes become the mock
     * server response consumed by recv(). We keep the SAME consumption order
     * the reference harness uses for the Unsubscribe path. */
    fuzzing::datasource::Datasource ds(data, size);

    /* --- Buffers: small fixed sizes, like the reference harness allocates ---
     * A declared remaining-length larger than rx_size is the root-cause write
     * past the end of this heap allocation. */
    const size_t tx_size = 1024;
    const size_t rx_size = 256;
    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(tx_size));
    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(rx_size));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_size);
    memset(rx_buf, 0, rx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &ctx;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* H4 scaffold: protocol level 5 so the V5 property path in the decoders
     * is active (ConnectAck / Unsubscribe-ack property parsing). */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Carve control fields the way the reference harness would ----
     * The reference harness builds topics/packet-ids from the datasource; we
     * keep the same consumption so the PoC's prefix still lines up. */
    word16 packet_id = 0;
    try {
        packet_id = ds.Get<uint16_t>();
    } catch (...) {
        packet_id = 1;
    }
    if (packet_id == 0) packet_id = 1;

    /* The remaining datasource bytes are the mock server's response stream.
     * This is the bytes-to-API mapping that makes the recorded PoC a valid
     * seed: recv() feeds these into MqttPacket_Read -> rx_buf, and the
     * declared remaining-length is attacker-controlled (never clamped). */
    std::vector<uint8_t> server;
    try {
        /* Pull a blob as the response payload, preserving datasource framing. */
        auto blob = ds.GetData(0);
        server.assign(blob.begin(), blob.end());
    } catch (...) {
        /* Fall back: use the tail of the raw input directly. */
        server.assign(data, data + size);
    }
    if (server.empty()) {
        server.assign(data, data + size);
    }

    /* ======================================================================
     * ANCHOR: reproduce the PoC's own route first.
     * MqttClient_Unsubscribe -> WaitType -> HandlePacket -> DecodePacket.
     * The mock recv() returns the fuzz bytes as the UNSUBSCRIBE_ACK, whose
     * remaining-length field is unbounded against rx_size.
     * ==================================================================== */
    {
        ctx.recv_data = server.data();
        ctx.recv_size = server.size();
        ctx.recv_pos = 0;

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        /* Pre-advance to the WAIT state so we exercise the decode path even
         * though the encode/write succeeds via the mock write callback. */
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        unsub.packet_id = packet_id;
        unsub.topic_count = 1;
        unsub.topics = &topic;

        (void)MqttClient_Unsubscribe(&client, &unsub);

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
        }
#endif
    }

    /* ======================================================================
     * H4 EXPLORE (new route, not used by any accepted harness):
     * MqttClient_Connect -> WaitType(CONNECT_ACK) -> DecodePacket ->
     * MqttDecode_ConnectAck. Same rx_buf, same trusted remaining-length /
     * V5 property-length assumption, reached through a DIFFERENT public entry.
     *
     * Reset the mock stream so the same fuzz bytes are reinterpreted as a
     * CONNACK response, and clear rx_buf to its allocated size.
     * ==================================================================== */
    {
        memset(rx_buf, 0, rx_size);
        ctx.recv_data = server.data();
        ctx.recv_size = server.size();
        ctx.recv_pos = 0;

        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.client_id = "fuzz";
        connect.clean_session = 1;
#ifdef WOLFMQTT_V5
        connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* MqttClient_Connect is declared in mqtt_client.h; it drives
         * MqttClient_WaitType with wait_type CONNECT_ACK, taking the
         * CONNECT_ACK branch of MqttClient_DecodePacket -> MqttDecode_ConnectAck
         * with the server's unbounded remaining-length / property length. */
        (void)MqttClient_Connect(&client, &connect);

#ifdef WOLFMQTT_V5
        if (connect.ack.props != NULL) {
            MqttClient_PropsFree(connect.ack.props);
        }
#endif
    }

    /* ======================================================================
     * Extra route variety: feed the same bytes through Ping, whose WaitType
     * decode also funnels into MqttClient_DecodePacket for whatever packet
     * type the fuzz-controlled header nibble selects (PINGRESP / arbitrary).
     * ==================================================================== */
    {
        memset(rx_buf, 0, rx_size);
        ctx.recv_data = server.data();
        ctx.recv_size = server.size();
        ctx.recv_pos = 0;

        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}