#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- per-input feed state used by the mock recv ---- */
namespace {
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};
FeedState g_feed = {nullptr, 0, 0};

/* Mock recv: hand the library the remaining fuzz bytes, exactly like the
 * reference harness's recv -- no re-encoding, no length prefix. */
int mock_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* nothing left: signal network error so the state machine unwinds */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int mock_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mock_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

int mock_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} /* namespace */

/* Keep rx buffer deliberately small so declared remaining-length / property
 * lengths parsed from the fuzz-controlled packet can exceed the allocation --
 * this is the controlled condition for the overflow class under analysis. */
#define RX_BUF_SZ 64
#define TX_BUF_SZ 256

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* ---- carve a few control bytes, give libFuzzer the whole range ---- */
    /* First control byte selects which AUTH-ish reason/first byte to splice,
     * but we DO NOT clamp the length fields -- the fuzzer owns them. */
    uint8_t ctrl = data[0];
    /* The remainder is the on-the-wire packet stream fed to the mock recv,
     * matching the reference harness's byte-to-API mapping (raw bytes in). */
    const uint8_t* payload = data;      /* feed from the very start: PoC seed */
    size_t payload_len = size;

    /* ---- allocate client-owned buffers ---- */
    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    if (!rx_buf || !tx_buf) { free(rx_buf); free(tx_buf); return 0; }
    memset(rx_buf, 0, RX_BUF_SZ);
    memset(tx_buf, 0, TX_BUF_SZ);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mock_connect;
    net.read       = mock_recv;
    net.write      = mock_write;
    net.disconnect = mock_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force the V5 dialect so the AUTH / property decode paths are live. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ================================================================
     * NEW ROUTE (H6): MqttClient_Auth -> WaitType(MQTT_MSG_AUTH)
     *                 -> DecodePacket (AUTH packet, V5 property decode).
     * Drive the same fuzz bytes through this uncovered public entry FIRST,
     * so on the fixed build the AUTH decode path gets explored.
     * ================================================================ */
#ifdef WOLFMQTT_V5
    {
        g_feed.data = payload;
        g_feed.size = payload_len;
        g_feed.pos  = 0;

        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* reason code selected from fuzz-controlled ctrl byte; the library
         * will parse the remaining-length/property-length from the recv
         * stream itself -- we do NOT clamp those. */
        auth.reason_code = (MqttAuthReason)(ctrl & 0xFF);

        (void)MqttClient_Auth(&client, &auth);

        /* release any props the decode may have allocated */
        if (auth.props != NULL) {
            MqttClient_PropsFree(auth.props);
            auth.props = NULL;
        }
    }
#endif

    /* ================================================================
     * ANCHOR: reproduce the recorded crash path.
     * MqttClient_Unsubscribe -> WaitType(UNSUBSCRIBE_ACK)
     *   -> MqttPacket_Read (mock recv returns fuzz bytes)
     *   -> MqttClient_DecodePacket -> MqttDecode_* overflow on small rx_buf.
     * Feed the SAME fuzz bytes the same raw way.
     * ================================================================ */
    {
        /* reset the feed so the anchor path sees the full PoC stream too */
        g_feed.data = payload;
        g_feed.size = payload_len;
        g_feed.pos  = 0;

        /* fresh, small rx buffer state so declared lengths can overrun it */
        memset(rx_buf, 0, RX_BUF_SZ);

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        topic.qos = MQTT_QOS_0;

        unsub.packet_id   = (word16)((data[1] << 8) | data[2]);
        unsub.topic_count = 1;
        unsub.topics      = &topic;
#ifdef WOLFMQTT_V5
        unsub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        /* start past BEGIN so we go straight into the WaitType/decode path
         * without requiring a successful encode+write first; if the library
         * demands BEGIN it will still perform the full round. */
        unsub.stat = MQTT_MSG_BEGIN;

        (void)MqttClient_Unsubscribe(&client, &unsub);

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
            unsub.ack.props = NULL;
        }
#endif
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}