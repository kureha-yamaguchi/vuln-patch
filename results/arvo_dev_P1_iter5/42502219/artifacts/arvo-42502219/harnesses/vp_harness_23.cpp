#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global fuzz-input stream fed through the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos  = 0;

static MqttClient g_client;
static MqttNet    g_net;

static uint8_t g_tx_buf[4096];
static uint8_t g_rx_buf[4096];

static bool g_inited = false;

/* recv: stream the fuzz bytes to the library, exactly like the reference
 * harness' recv() does. Return bytes or error when exhausted. */
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_pos >= g_size) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_size - g_pos;
    int n = (int)(remain < (size_t)buf_len ? remain : (size_t)buf_len);
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_connect_cb(void *context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void ensure_init(void)
{
    if (g_inited) return;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv;
    g_net.write      = mqtt_write;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, (int)sizeof(g_tx_buf),
                    g_rx_buf, (int)sizeof(g_rx_buf),
                    1000);

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
}

/* Reset only the per-input stream + message/packet parse state so the
 * client object is reusable across fuzz iterations without reinit. */
static void reset_stream(const uint8_t* data, size_t size)
{
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* reset parse state machine so each call starts at MQTT_MSG_BEGIN */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;
    g_client.write.pos = 0;
    g_client.write.len = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;

    ensure_init();

    /* ---------------------------------------------------------------
     * NEW ROUTE (H6): drive MqttClient_Unsubscribe, whose WaitType
     * expects an UNSUBACK and runs DecodePacket ->
     * MqttDecode_UnsubscribeAck -> MqttDecode_Props/Vbi on the same
     * rx_buf the recv callback fills from the fuzz bytes. The fuzzer
     * owns the props_len / property payload inside the UNSUBACK frame.
     *
     * The recv callback streams (data,size) byte-for-byte, exactly the
     * way the reference harness feeds the client, so the recorded PoC
     * still reaches MqttPacket_Read -> DecodePacket with identical bytes.
     * ------------------------------------------------------------- */
    {
        reset_stream(data, size);

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";

        unsub.packet_id   = 1;
        unsub.topic_count = 1;
        unsub.topics      = topics;

        /* This encodes an UNSUBSCRIBE (write is a no-op) and then waits
         * for the UNSUBACK, pulling the fuzz bytes through recv into the
         * UnsubscribeAck decode path (H6). */
        (void)MqttClient_Unsubscribe(&g_client, &unsub);

#ifdef WOLFMQTT_V5
        if (unsub.ack.props) {
            MqttProps_Free(unsub.ack.props);
            unsub.ack.props = NULL;
        }
#endif
    }

    /* ---------------------------------------------------------------
     * ANCHOR: feed the same bytes to the generic wait path, which is
     * the exact route the recorded PoC crashes through
     * (WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect ->
     *  Decode_Props -> Decode_Vbi). This keeps the PoC a valid seed.
     * ------------------------------------------------------------- */
    {
        reset_stream(data, size);
        (void)MqttClient_WaitMessage(&g_client, 1000);

#ifdef WOLFMQTT_V5
        if (g_client.msg.disconnect.props) {
            MqttProps_Free(g_client.msg.disconnect.props);
            g_client.msg.disconnect.props = NULL;
        }
#endif
    }

    return 0;
}