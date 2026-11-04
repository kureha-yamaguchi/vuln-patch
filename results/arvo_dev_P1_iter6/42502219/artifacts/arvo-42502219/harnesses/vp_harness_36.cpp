#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- globals owned for the lifetime of the process ---- */
static bool            g_inited = false;
static MqttClient      g_client;
static MqttNet         g_net;
static byte*           g_tx_buf = nullptr;
static byte*           g_rx_buf = nullptr;
static const int       TX_SIZE  = 1024;
static const int       RX_SIZE  = 1024;

/* fuzz-input feed state for the fake network recv */
static const uint8_t*  g_data   = nullptr;
static size_t          g_size   = 0;
static size_t          g_off    = 0;

/* ---------------- fake network callbacks ---------------- */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_off <= g_size) ? (g_size - g_off) : 0;
    if (remain == 0) {
        /* No more bytes: signal an error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    int n = buf_len;
    if ((size_t)n > remain)
        n = (int)remain;
    memcpy(buf, g_data + g_off, (size_t)n);
    g_off += (size_t)n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so encode/send paths succeed. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---------------- one-time initialization -------------- */
static bool do_init(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Force the v5 property-decode path to be taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

/* ---------------- the harness -------------------------- */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_inited) {
        if (!do_init())
            return 0;
        g_inited = true;
    }

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the fuzz-input feed so the fake recv() serves these bytes. */
    g_data = data;
    g_size = size;
    g_off  = 0;

    /* reset packet read state between inputs */
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos       = 0;
    g_client.read.total     = 0;
    g_client.write.pos      = 0;
    g_client.write.total    = 0;

    /*
     * ANCHOR: feed (data, size) to the generic wait path exactly as the
     * reference harness does. This reproduces the PoC: the fake recv()
     * delivers the packet bytes into client->rx_buf, MqttPacket_Read sizes
     * client->packet.buf_len from them, then MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi walks
     * the unchecked v5 property fields.
     */
    {
        /* zero the whole message object (MqttMsgStat lives at the top) */
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    /*
     * EXPLORE: open a NEW ROUTE into MqttClient_WaitType that the reference
     * harness and other accepted harnesses do not drive with a dedicated
     * decode object: MqttClient_Subscribe issues a SUBSCRIBE and then waits
     * for a SUBSCRIBE_ACK, dispatching through MqttClient_WaitType with a
     * specific wait_type (not MQTT_PACKET_TYPE_ANY). The same fuzz bytes are
     * replayed from the start so the v5 property decode of whatever packet
     * type arrives is exercised on a distinct call path / packet object.
     */
    {
        g_off = 0;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.read.pos       = 0;
        g_client.read.total     = 0;
        g_client.write.pos      = 0;
        g_client.write.total    = 0;

        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos          = MQTT_QOS_0;

        sub.packet_id   = (word16)((data[0] << 8) | data[1]);
        sub.topic_count = 1;
        sub.topics      = topics;

        (void)MqttClient_Subscribe(&g_client, &sub);

#ifdef WOLFMQTT_V5
        if (sub.props != nullptr) {
            MqttProps_Free(sub.props);
            sub.props = nullptr;
        }
#endif
    }

    /*
     * EXPLORE 2: another distinct wait_type route via Unsubscribe, which
     * leads to MqttDecode_UnsubscribeAck -> MqttDecode_Props in the v5 path.
     */
    {
        g_off = 0;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.read.pos       = 0;
        g_client.read.total     = 0;
        g_client.write.pos      = 0;
        g_client.write.total    = 0;

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos          = MQTT_QOS_0;

        unsub.packet_id   = (word16)((data[0] << 8) | data[1]);
        unsub.topic_count = 1;
        unsub.topics      = topics;

        (void)MqttClient_Unsubscribe(&g_client, &unsub);

#ifdef WOLFMQTT_V5
        if (unsub.props != nullptr) {
            MqttProps_Free(unsub.props);
            unsub.props = nullptr;
        }
#endif
    }

    return 0;
}