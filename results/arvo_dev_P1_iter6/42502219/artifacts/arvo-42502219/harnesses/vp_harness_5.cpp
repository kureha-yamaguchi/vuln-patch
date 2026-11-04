#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Fake network backed by the fuzz input ---- */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

static int fake_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fake_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fake_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fake_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* The reference harness hands the raw fuzz bytes to the recv callback as
     * the wire stream and drives decoding through MqttClient_WaitMessage.
     * We keep that byte-to-API mapping EXACTLY for the anchor, and add a new
     * route: MqttClient_Connect -> MqttClient_WaitType -> MqttDecode_ConnectAck
     * -> MqttDecode_Props, driven by the very same bytes. */

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Buffers owned by us; sized generously but fixed so the overflow is
     * against a real heap allocation, matching the original crash model. */
    const int RX_BUF_LEN = 1024;
    const int TX_BUF_LEN = 1024;
    byte* rx_buf = (byte*)malloc(RX_BUF_LEN);
    byte* tx_buf = (byte*)malloc(TX_BUF_LEN);
    if (!rx_buf || !tx_buf) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fake_connect;
    net.read       = fake_recv;
    net.write      = fake_write;
    net.disconnect = fake_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ NULL,
                             tx_buf, TX_BUF_LEN,
                             rx_buf, RX_BUF_LEN,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force the MQTT v5 property-decoding path (the vulnerable branch). */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* -------- NEW ROUTE: MqttClient_Connect (-> MqttDecode_ConnectAck) --------
     * Build a minimal connect request in-memory; the response the client reads
     * back during the handshake is the fuzz stream itself. Because the recv
     * callback returns whatever bytes the fuzzer supplied, the CONNACK (type
     * byte 0x20) and its v5 property block are fully attacker-controlled,
     * driving MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    {
        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session  = 1;
        connect.client_id      = "f";
#ifdef WOLFMQTT_V5
        connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drives the handshake; the ACK is parsed from our fuzz-fed recv. */
        (void)MqttClient_Connect(&client, &connect);

        /* Release any properties the decode may have allocated. */
#ifdef WOLFMQTT_V5
        if (connect.ack.props != NULL) {
            MqttProps_Free(connect.ack.props);
            connect.ack.props = NULL;
        }
#endif
    }

    /* -------- ANCHOR: replay remaining fuzz bytes as generic packets --------
     * Rewind the feed so WaitMessage sees the original stream from the top,
     * preserving the reference harness's exact byte-to-API mapping for the
     * recorded PoC (type byte -> MqttClient_DecodePacket dispatch). */
    g_feed.pos = 0;

    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(&client, /*timeout_ms*/ 100);
        if (rc < 0) break;
    }

    /* Free any properties that may hang off the client's shared msg object. */
#ifdef WOLFMQTT_V5
    /* client.msg is a union of packet objects; props live at known members.
     * Only free pointers the library set; harmless if NULL. */
    if (client.msg.connect_ack.props != NULL) {
        MqttProps_Free(client.msg.connect_ack.props);
        client.msg.connect_ack.props = NULL;
    }
    if (client.msg.disconnect.props != NULL) {
        MqttProps_Free(client.msg.disconnect.props);
        client.msg.disconnect.props = NULL;
    }
    if (client.msg.publish_resp.props != NULL) {
        MqttProps_Free(client.msg.publish_resp.props);
        client.msg.publish_resp.props = NULL;
    }
#endif

    free(rx_buf);
    free(tx_buf);
    return 0;
}