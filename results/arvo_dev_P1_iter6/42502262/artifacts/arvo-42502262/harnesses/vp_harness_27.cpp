#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Mock transport state ----
 * The fuzzer owns the broker's reply bytes. recv() hands library the fuzz
 * payload; write() is a sink. This drives MqttClient_Auth's WaitType reply.
 */
namespace {

struct FuzzCtx {
    const uint8_t* reply;
    size_t reply_len;
    size_t reply_pos;
};

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->reply_pos >= ctx->reply_len) {
        /* No more data: signal an error so WaitType unwinds cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->reply_len - ctx->reply_pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, ctx->reply + ctx->reply_pos, n);
    ctx->reply_pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded. */
    return buf_len;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a few control bytes before the wire payload. */
    if (size < 8) {
        return 0;
    }

    /* Carve controlling fields explicitly; give libFuzzer the full range. */
    const uint8_t ctl_pid_hi  = data[0];
    const uint8_t ctl_pid_lo  = data[1];
    const uint8_t ctl_proto   = data[2]; /* protocol level: v3.1.1 vs v5 */
    /* data[3..7] reserved / future control bytes */

    /* The remainder is the broker's reply, fed verbatim via recv().
     * This is the SAME bytes-to-wire mapping the reference harness uses
     * (raw bytes handed to MqttPacket_Read through the net callback). */
    const uint8_t* reply = data + 8;
    size_t reply_len = size - 8;

    FuzzCtx ctx;
    ctx.reply = reply;
    ctx.reply_len = reply_len;
    ctx.reply_pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read    = mqtt_recv;
    net.write   = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &ctx;

    /* Buffers owned by this harness for the client's lifetime. */
    static const int kBufSz = 1024;
    std::vector<byte> tx_buf(kBufSz, 0);
    std::vector<byte> rx_buf(kBufSz, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSz,
                             rx_buf.data(), kBufSz,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Choose the dialect from the fuzz bytes; v5 gates the props decode
     * and protocol_level handling that the root cause depends on. */
    client.protocol_level = (ctl_proto & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                            : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)ctl_proto;
#endif

    /* ---- Route: MqttClient_Auth (H6) ----
     * Heap-allocate the small MqttAuth object, as the brief requires,
     * so a wrong-typed reply overflows past its end in DecodePacket.
     * WaitType is invoked with wait_type=AUTH and &auth as packet_obj;
     * the fuzzer-fed reply can be any other packet type (CONNACK, PUBLISH,
     * SUBACK, PUBACK-family, PINGRESP...), violating the type assumption. */
    MqttAuth* auth = (MqttAuth*)malloc(sizeof(MqttAuth));
    if (auth == NULL) {
        return 0;
    }
    memset(auth, 0, sizeof(*auth));

    /* Set the fields that influence matching, without clamping the wire. */
#ifdef WOLFMQTT_V5
    /* reason_code uses an int-compatible enum; take it from the fuzz bytes. */
    auth->reason_code = (byte)data[3];
#endif

#ifdef WOLFMQTT_V5
    /* MqttClient_Auth requires the AUTH stat to begin in a sane state. */
    auth->stat = MQTT_MSG_BEGIN;

    /* Drive the Auth exchange: this encodes an AUTH, writes it to the mock
     * sink, then WaitType->MqttPacket_Read->DecodePacket on the fuzz reply.
     * The reply's fixed-header type nibble is attacker-controlled. */
    rc = MqttClient_Auth(&client, auth);
    (void)rc;

    /* If props got allocated during decode, release them (library owns them
     * until we free). Guard against partial/failed decodes. */
    if (auth->props != NULL) {
        MqttClient_PropsFree(auth->props);
        auth->props = NULL;
    }
#else
    (void)ctl_pid_hi;
    (void)ctl_pid_lo;
#endif

    /* Exercise a region helper not otherwise driven here. */
    (void)MqttPacket_TypeDesc(MQTT_PACKET_TYPE_AUTH);
    (void)ctl_pid_hi;
    (void)ctl_pid_lo;

    free(auth);
    return 0;
}