#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global fuzz-input stream fed to the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos  = 0;

static MqttClient g_client;
static MqttNet    g_net;

static uint8_t g_tx_buf[4096];
static uint8_t g_rx_buf[4096];

static bool g_inited = false;

/* ---- network callbacks: feed the raw fuzz bytes verbatim ---- */
static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (avail == 0) {
        /* no more bytes: signal timeout/error so the client stops waiting */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void ensure_init(void)
{
    if (g_inited) return;
    g_inited = true;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    memset(&g_client, 0, sizeof(g_client));
    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, (int)sizeof(g_tx_buf),
                    g_rx_buf, (int)sizeof(g_rx_buf),
                    1000);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;

    ensure_init();

    /* Reset the client's parsing state so each input starts clean,
       exactly how the reference harness re-reads a fresh packet. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
#ifdef WOLFMQTT_V5
    /* Force the MQTT v5 property path to be taken (H5 needs protocol_level 5) */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- ANCHOR: feed the fuzz bytes verbatim as the recv stream,
       identical byte-to-API mapping as the reference harness.
       MqttClient_WaitMessage -> WaitType -> MqttPacket_Read (via recv_cb)
       -> MqttClient_DecodePacket -> MqttDecode_{Disconnect,Auth,...}
       -> MqttDecode_Props -> MqttDecode_Vbi  ---- */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* free any properties the decode may have allocated onto msg */
    MqttProps_Free(g_client.msg.disconnect.props);
    MqttProps_Free(g_client.msg.auth.props);
    MqttProps_Free(g_client.msg.connect_ack.props);
    MqttProps_Free(g_client.msg.publish.props);
    MqttProps_Free(g_client.msg.publish_resp.props);

    /* ---- EXPLORE: open NEW routes into the same region via public
       entry points the accepted harnesses do not call.
       Each of these drives MqttClient_WaitType -> DecodePacket with the
       SAME v5 property state, letting the fuzzer reach the AUTH / PING /
       SUBSCRIBE / UNSUBSCRIBE decode branches (H5 and siblings). ---- */

    /* Re-serve the same bytes for the next waiter call. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* Route 1: PING_ex -> WaitType(PING_RESP) */
    {
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        memset(&g_client.packet, 0, sizeof(g_client.packet));
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        g_data = data; g_size = size; g_pos = 0;
        (void)MqttClient_Ping_ex(&g_client, &ping);
    }

    /* Route 2: Subscribe -> WaitType(SUBSCRIBE_ACK), carve a topic from
       the tail of the fuzz input so mutations can steer it. */
    {
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        memset(&g_client.packet, 0, sizeof(g_client.packet));

        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        /* NUL-terminated topic string carved from input */
        static char topic_buf[64];
        size_t tlen = size < (sizeof(topic_buf) - 1) ? size
                                                     : (sizeof(topic_buf) - 1);
        memcpy(topic_buf, data, tlen);
        topic_buf[tlen] = '\0';
        topic.topic_filter = topic_buf;
        topic.qos = MQTT_QOS_0;

        sub.packet_id   = (word16)((data[0] << 8) | data[1]);
        sub.topic_count = 1;
        sub.topics      = &topic;

        g_data = data; g_size = size; g_pos = 0;
        (void)MqttClient_Subscribe(&g_client, &sub);
        MqttProps_Free(g_client.msg.subscribe_ack.props);
    }

    /* Route 3: Unsubscribe -> WaitType(UNSUBSCRIBE_ACK) */
    {
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        memset(&g_client.packet, 0, sizeof(g_client.packet));

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        static char utopic_buf[64];
        size_t utlen = size < (sizeof(utopic_buf) - 1) ? size
                                                       : (sizeof(utopic_buf) - 1);
        memcpy(utopic_buf, data, utlen);
        utopic_buf[utlen] = '\0';
        topic.topic_filter = utopic_buf;
        topic.qos = MQTT_QOS_0;

        unsub.packet_id   = (word16)((data[0] << 8) | data[1]);
        unsub.topic_count = 1;
        unsub.topics      = &topic;

        g_data = data; g_size = size; g_pos = 0;
        (void)MqttClient_Unsubscribe(&g_client, &unsub);
        MqttProps_Free(g_client.msg.unsubscribe_ack.props);
    }

    g_data = nullptr;
    g_size = 0;
    g_pos  = 0;

    return 0;
}