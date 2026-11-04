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

/* ---- Mock transport that feeds fuzz bytes back as server data ---- */

namespace {

struct FuzzState {
    const uint8_t* recv_data = nullptr;
    size_t recv_size = 0;
    size_t recv_pos = 0;
};

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->recv_pos >= st->recv_size) {
        /* No more data: signal network end so library stops cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->recv_size - st->recv_pos;
    size_t want = (size_t)buf_len;
    size_t n = want < avail ? want : avail;
    memcpy(buf, st->recv_data + st->recv_pos, n);
    st->recv_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    /* ---- Buffer sizing: mirror the reference harness (sizes derived from
     * the fuzz stream so the declared packet length can exceed them). ---- */
    size_t rx_size = 0;
    size_t tx_size = 0;
    try {
        rx_size = (ds.Get<uint16_t>() % 1024) + 2;
        tx_size = (ds.Get<uint16_t>() % 1024) + 2;
    } catch (...) {
        rx_size = 64;
        tx_size = 64;
    }

    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(rx_size));
    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(tx_size));
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_size);
    memset(tx_buf, 0, tx_size);

    /* ---- The remainder of the fuzz input is the server's response stream.
     * This is exactly what the reference harness feeds back via recv().
     * We do NOT re-encode it; the raw bytes become the CONNACK/UNSUBACK. ---- */
    std::vector<uint8_t> server_bytes;
    try {
        /* Consume the rest of the stream as a raw blob, matching how the
         * reference harness hands recv() the fuzz-controlled bytes. */
        auto blob = ds.GetData(0);
        server_bytes.assign(blob.begin(), blob.end());
    } catch (...) {
        /* fall back to the raw remainder of (data,size) */
    }
    if (server_bytes.empty()) {
        /* Direct remainder fallback so the PoC bytes still reach the API */
        server_bytes.assign(data, data + size);
    }

    FuzzState st;
    st.recv_data = server_bytes.data();
    st.recv_size = server_bytes.size();
    st.recv_pos = 0;

    /* ---- Network setup ---- */
    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &st;

    /* ---- Client init ---- */
    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* H4 scaffold: protocol level 5 so the CONNACK decode takes the V5
     * property path in MqttDecode_ConnectAck. Fuzzer owns the property
     * length / body in the server bytes. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* =====================================================================
     * NEW ROUTE (H4): MqttClient_Connect -> WaitType(CONNECT_ACK)
     *                 -> DecodePacket -> MqttDecode_ConnectAck
     *
     * The mock recv() returns the fuzz bytes as the server's CONNACK.
     * The first server byte is the fixed-header type nibble; the fuzzer
     * controls remaining-length, ack flags, reason code, and (V5) the
     * property length and body — none clamped to safe values.
     * This drives the CONNECT_ACK branch that no accepted harness exercises.
     * ===================================================================== */
    {
        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session = 1;
        connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
        connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
        connect.ack = ack;

        rc = MqttClient_Connect(&client, &connect);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (connect.ack.props != NULL) {
            MqttClient_PropsFree(connect.ack.props);
            connect.ack.props = NULL;
        }
#endif
    }

    /* =====================================================================
     * ANCHOR: keep the recorded-PoC route alive. After the connect handshake
     * consumes part of the stream, drive the same bytes through Unsubscribe,
     * which waits for UNSUBSCRIBE_ACK via the identical WaitType ->
     * DecodePacket funnel (the PoC's original crash site). Reset the recv
     * cursor so the PoC bytes can again size the (over-long) packet.
     * ===================================================================== */
    {
        /* Rewind so the UNSUBACK decode sees the same fuzz-controlled
         * remaining-length the PoC relies on. */
        st.recv_pos = 0;

        /* Reset packet/connection bookkeeping without freeing library-owned
         * buffers. */
        client.packet.stat = MQTT_PK_BEGIN;

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos = MQTT_QOS_0;

        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = topics;
        unsub.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
            unsub.ack.props = NULL;
        }
#endif
    }

    /* ---- teardown: free only what we allocated ---- */
    free(rx_buf);
    free(tx_buf);
    return 0;
}