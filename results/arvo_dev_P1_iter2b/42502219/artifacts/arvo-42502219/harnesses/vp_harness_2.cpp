#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Context passed to the net callbacks: the fuzz input stream and a cursor. */
struct FuzzNetCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Feed bytes from the fuzz input to the client exactly as the reference
 * harness's recv does: hand over the raw stream, no re-encoding. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzNetCtx* ctx = static_cast<FuzzNetCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (avail == 0) {
        /* No more data to deliver */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback (required by MqttClient_Init) */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* The PoC is 189 bytes; need at least a header's worth to be useful,
     * but don't impose an arbitrary high minimum that would reject the
     * recorded seed. */
    if (data == nullptr || size < 2) {
        return 0;
    }

    /* Buffers for the client. Sized generously so MqttPacket_Read can place
     * the whole packet; the reference harness allocated these in
     * Initialize(). Use heap so ASAN can catch overflow of the rx buffer,
     * which is where the original overflow READ landed. */
    const int rx_buf_len = (int)size + 16;
    const int tx_buf_len = 1024;

    byte* rx_buf = (byte*)malloc((size_t)rx_buf_len);
    byte* tx_buf = (byte*)malloc((size_t)tx_buf_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    FuzzNetCtx netctx;
    netctx.data = data;
    netctx.size = size;
    netctx.pos = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &netctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* The crash path lives under WOLFMQTT_V5 property decoding. Make sure the
     * protocol level advertises v5 so Disconnect/Props decode runs. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* PRIMARY ROUTE (anchors the PoC):
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * MqttPacket_Read (pulls our bytes via fuzz_recv) ->
     * MqttClient_DecodePacket -> MqttDecode_Disconnect ->
     * MqttDecode_Props -> MqttDecode_Vbi (crash frame).
     * Feed the raw fuzz bytes exactly as the reference harness does. */
    rc = MqttClient_WaitMessage(&client, 1000);
    (void)rc;

    /* EXPLORE: drive the same parsed stream through a second wait. The client
     * state machine may now be in a READ/READ_PAYLOAD state; a second call
     * re-enters MqttClient_WaitType and can re-run the decode path on any
     * remaining buffered bytes, exercising a different entry state. */
    netctx.pos = 0; /* let more of the stream be consumed again */
    rc = MqttClient_WaitMessage_ex(&client, &client.msg, 1000);
    (void)rc;

    free(rx_buf);
    free(tx_buf);
    return 0;
}