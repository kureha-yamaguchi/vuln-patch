#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- per-run feed state for the recv callback ---- */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_off = 0;
}

/* recv: hand the fuzz bytes to MqttPacket_Read exactly as-is (no re-encode).
 * This is the same bytes->rx_buf mapping the reference harness uses. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    if (g_off >= g_size)
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> read fails cleanly */

    size_t avail = g_size - g_off;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len; /* pretend the whole packet was sent */
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a couple of control bytes plus a minimal packet. */
    if (size < 4)
        return 0;

    /* Carve a selector so mutations steer into the (un)subscribe-ack route,
     * but DO NOT re-encode the payload: the rest of the bytes are fed raw into
     * the rx buffer, preserving the PoC's bytes->API mapping. */
    const uint8_t route_sel = data[0];

    /* Remaining bytes are the on-wire packet(s) the server "sends" us. */
    const uint8_t* pkt = data + 1;
    size_t pkt_len = size - 1;

    /* Buffers for the client. rx must be large enough to hold a parsed packet;
     * keep it heap-allocated so ASan tracks overruns of the rx buffer that the
     * props decoder may cause. */
    const int RXTX = 1024;
    byte* rx_buf = (byte*)malloc(RXTX);
    byte* tx_buf = (byte*)malloc(RXTX);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, RXTX);
    memset(tx_buf, 0, RXTX);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net,
                             /* msg_cb */ NULL,
                             tx_buf, RXTX,
                             rx_buf, RXTX,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the recv feed at the packet bytes for this run. */
    g_data = pkt;
    g_size = pkt_len;
    g_off = 0;

    /* NEW ROUTE: drive the UNSUBSCRIBE / SUBSCRIBE paths, which reach
     * MqttDecode_UnsubscribeAck / MqttDecode_SubscribeAck -> MqttDecode_Props
     * -> MqttDecode_Vbi. These public entry points are NOT used by any
     * accepted harness (which only use MqttClient_WaitMessage / Connect).
     *
     * MqttClient_Unsubscribe sends the UNSUBSCRIBE request (our fuzz_write
     * swallows it) and then waits for the UNSUBSCRIBE_ACK, decoding whatever
     * bytes our recv callback supplies -> the props overrun site. */
    switch (route_sel & 0x03) {
        case 0: {
            /* Route A: Unsubscribe -> waits for UNSUBSCRIBE_ACK (0xB0). */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));

            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";

            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;

            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* Route B: Ping -> waits for PING_RESP, but the generic
             * WaitType/DecodePacket machinery will still parse whatever
             * packet type the fuzz bytes declare (e.g. 0x90 SUBSCRIBE_ACK /
             * 0xB0 UNSUBSCRIBE_ACK) because WaitType decodes by the header's
             * own type byte before matching wait_type. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        default: {
            /* Route C: generic wait, but reached via a distinct object so the
             * fuzz bytes' own packet-type byte selects SUBSCRIBE_ACK /
             * UNSUBSCRIBE_ACK decoding inside DecodePacket. */
            (void)MqttClient_WaitMessage(&client, 1000);
            break;
        }
    }

    /* Second pass: after the first decode consumed some bytes, re-run a
     * different route over the remaining stream to exercise re-entrant use
     * of the same props-decode machinery with a shifted buffer. */
    if (g_off < g_size) {
        MqttUnsubscribe unsub2;
        memset(&unsub2, 0, sizeof(unsub2));
        MqttTopic t2[1];
        memset(t2, 0, sizeof(t2));
        t2[0].topic_filter = "b";
        unsub2.packet_id = 2;
        unsub2.topic_count = 1;
        unsub2.topics = t2;
        (void)MqttClient_Unsubscribe(&client, &unsub2);
    }

    MqttClient_DeInit(&client);

    g_data = nullptr;
    g_size = 0;
    g_off = 0;

    free(rx_buf);
    free(tx_buf);
    return 0;
}