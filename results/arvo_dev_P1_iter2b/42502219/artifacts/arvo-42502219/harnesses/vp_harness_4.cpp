#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feed the raw fuzz bytes to the client exactly as the reference harness does:
 * the network recv callback hands out the (data,size) buffer, and
 * MqttClient_WaitMessage drives MqttClient_DecodePacket -> MqttDecode_Disconnect
 * -> MqttDecode_Props -> MqttDecode_Vbi over the attacker-controlled bytes. */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->off >= ctx->size) {
        /* Nothing left to serve -> signal EOF-ish error so client stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, ctx->data + ctx->off, n);
    ctx->off += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.off = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    /* Buffers large enough to hold the full fuzz payload so MqttPacket_Read
     * can read the whole packet into rx_buf and hand it to the decoders.
     * These are the allocation that the overflow READs past (cf. the
     * reference harness Initialize() frame in the crash report). */
    const int bufsz = (int)(size + 16);
    byte* tx_buf = (byte*)malloc(bufsz);
    byte* rx_buf = (byte*)malloc(bufsz);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL, tx_buf, bufsz,
                             rx_buf, bufsz, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property parsing path (MqttDecode_Props/Vbi) is active. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Primary route: generic wait pulls a packet off the wire and decodes it.
     * With a DISCONNECT (0xE0) fixed header this reaches MqttDecode_Disconnect
     * -> MqttDecode_Props -> MqttDecode_Vbi, the crash path. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* EXPLORE: rewind and drive the same bytes through WaitMessage_ex which
     * uses the client's own msg object, exercising a slightly different
     * packet_obj aliasing into MqttClient_WaitType / DecodePacket. */
    ctx.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = MQTT_PK_BEGIN;
    client.msg.stat = MQTT_MSG_BEGIN;
    (void)MqttClient_WaitMessage_ex(&client, &client.msg, 1000);

    /* EXPLORE: a dedicated DISCONNECT wait, same decode region but via the
     * disconnect object as packet_obj. */
    ctx.off = 0;
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        client.packet.stat = MQTT_PK_BEGIN;
        disc.stat = MQTT_MSG_BEGIN;
        /* MqttClient_WaitType is internal; reach it through a public wait. */
        (void)MqttClient_WaitMessage_ex(&client, (MqttObject*)&disc, 1000);
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}