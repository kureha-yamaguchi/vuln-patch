#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feed the raw fuzz bytes straight into the client's receive path.
 * This mirrors the reference harness's byte-to-API mapping: the PoC
 * bytes ARE the on-wire packet, delivered verbatim through the recv
 * callback, then parsed by MqttClient_WaitMessage ->
 * MqttClient_DecodePacket -> MqttDecode_Disconnect -> MqttDecode_Props
 * -> MqttDecode_Vbi.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;

    size_t avail = (g_state.pos < g_state.size)
                       ? (g_state.size - g_state.pos)
                       : 0;
    if (avail == 0) {
        /* No more bytes: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;

    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /* Receive buffer sized to hold the whole input (matches the
     * reference harness's single pre-allocated rx buffer). */
    const int rx_buf_len = (int)size + 16;
    const int tx_buf_len = 256;

    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);
    if (rx_buf == NULL || tx_buf == NULL) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttClient* client = (MqttClient*)malloc(sizeof(MqttClient));
    MqttNet* net = (MqttNet*)malloc(sizeof(MqttNet));
    if (client == NULL || net == NULL) {
        free(client);
        free(net);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(client, 0, sizeof(MqttClient));
    memset(net, 0, sizeof(MqttNet));

    net->connect = fuzz_connect;
    net->read = fuzz_recv;
    net->write = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context = client;

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    int rc = MqttClient_Init(client, net, NULL,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        MqttClient_DeInit(client);
        free(client);
        free(net);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property decoding is engaged so DISCONNECT properties
     * are parsed (this is the path that reaches MqttDecode_Props ->
     * MqttDecode_Vbi). */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    MqttClient_SetPropertyCallback(client, NULL, NULL);
#endif

    /* Anchor: drive the raw PoC bytes through the real decode path.
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * DecodePacket -> MqttDecode_Disconnect -> Props -> Vbi. */
    (void)MqttClient_WaitMessage(client, 1000);

    /* Explore: reset the receive cursor and re-drive, exercising the
     * re-entrant / repeated-use path (message state machine already
     * advanced) which takes a different route into the decoder. */
    g_state.pos = 0;
    memset(&client->msg, 0, sizeof(client->msg));
    (void)MqttClient_WaitMessage_ex(client, &client->msg, 1000);

    MqttClient_DeInit(client);
    free(client);
    free(net);
    free(rx_buf);
    free(tx_buf);
    return 0;
}