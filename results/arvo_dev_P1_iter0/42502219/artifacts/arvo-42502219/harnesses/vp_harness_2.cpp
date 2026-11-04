#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feeds the fuzzed bytes into the client as if they arrived from the network.
 * This mirrors the reference harness's recv() callback: the raw (data,size)
 * buffer IS the wire data, with no re-encoding or length prefix. */
namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzFeed g_feed;

int fz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more data: signal error so MqttPacket_Read terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal header to be interesting. */
    if (size < 2) return 0;
    /* Cap to keep the rx buffer allocation bounded, matching a realistic
     * network buffer size. The crash's allocation was fixed-size in
     * Initialize(); we emulate that with a bounded rx buffer. */
    const int RX_BUF_SIZE = 1024;
    const int TX_BUF_SIZE = 1024;

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    MqttClient client;
    MqttNet net;
    byte* tx_buf = (byte*)malloc(TX_BUF_SIZE);
    byte* rx_buf = (byte*)malloc(RX_BUF_SIZE);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fz_connect;
    net.read       = fz_recv;
    net.write      = fz_write;
    net.disconnect = fz_disconnect;
    net.context    = NULL;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SIZE,
                             rx_buf, RX_BUF_SIZE,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property decoding is engaged so the Props/Vbi path is live. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Primary anchor: drive the fuzzed bytes through the full
     * WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect ->
     * Decode_Props -> Decode_Vbi chain. The packet type byte at data[0]
     * selects which decoder runs; a DISCONNECT (0xE0) reaches the
     * reported crash frame, but letting the fuzzer mutate it lets us
     * exercise sibling decoders (Publish, ConnectAck, SubscribeAck, ...)
     * that share the same unguarded Decode_Props/Decode_Vbi root cause. */
    rc = MqttClient_WaitMessage(&client, 1000);
    (void)rc;

    /* Re-entrant exploration: feed the same buffer again from the start to
     * exercise repeated decode with potentially non-reset client state. */
    g_feed.pos = 0;
    client.msg.stat = MQTT_MSG_BEGIN;
    rc = MqttClient_WaitMessage_ex(&client, &client.msg, 1000);
    (void)rc;

    /* Clean up any properties the decoder may have allocated. */
#ifdef WOLFMQTT_V5
    /* MqttProps are managed internally; MqttClient does not expose a single
     * free for client.msg props, but MqttProps_Free is public. Guard each. */
    if (client.msg.disconnect.props != NULL) {
        MqttProps_Free(client.msg.disconnect.props);
        client.msg.disconnect.props = NULL;
    }
#endif

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}