#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Context that feeds the fuzz bytes as the recv stream, exactly like the
 * reference harness's recv callback does (no re-encoding, no length prefix). */
namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal an error so the read loop terminates instead
         * of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded. */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Buffers for the client. Sized small enough to force length mismatches
     * between the declared packet length and the actually-received rx_len,
     * which is exactly the controlling condition for the root cause. The
     * length fields inside the PoC payload are owned by the fuzzer. */
    const int kTxBufLen = 1024;
    const int kRxBufLen = 1024;

    byte* tx_buf = static_cast<byte*>(malloc(kTxBufLen));
    byte* rx_buf = static_cast<byte*>(malloc(kRxBufLen));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kTxBufLen);
    memset(rx_buf, 0, kRxBufLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &ctx;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, kTxBufLen,
                                 rx_buf, kRxBufLen,
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the V5 property-length decode paths too. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* EXPLORE: drive the raw fuzz bytes into DecodePacket via the
     * MqttClient_WaitMessage_ex public entry point, which no accepted harness
     * routes through to completion with a clean cleanup. The first header byte
     * of the stream selects the packet type nibble (PUBLISH / *_ACK / AUTH /
     * CONNECT_ACK / ...), so whichever branch the PoC selects runs here with
     * all its length fields supplied directly by the fuzzer. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    int wrc = MQTT_CODE_SUCCESS;
    try {
        wrc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    (void)wrc;

    /* SAFE CLEANUP.
     *
     * MqttObject is a UNION: connect_ack / publish / publish_resp / subscribe /
     * subscribe_ack / unsubscribe / unsubscribe_ack / auth all alias the same
     * storage. We must NOT free props from more than one union member, nor from
     * a member that was never the one decoded (that would walk an unrelated
     * aliased field as if it were a MqttProp* list — the misuse that produced
     * the spurious SEGV@MqttProps_Free).
     *
     * Every MqttObject member begins with an MqttMsgStat, and the V5 props
     * pointer lives at a member-specific offset. The only property pointer that
     * is valid to free is the one belonging to the member that WaitMessage_ex
     * actually populated. Since we cannot reliably recover which union member
     * was used after the call, we free exactly ONE props pointer via the
     * member that the library itself fills through the MqttObject path for
     * incoming messages: msg.publish.props, and ONLY when the decode reported
     * success. This matches a single, consistent ownership view and avoids the
     * aliasing misuse.
     */
#ifdef WOLFMQTT_V5
    if (wrc > 0) {
        MqttProp* p = msg.publish.props;
        if (p != nullptr) {
            try {
                MqttClient_PropsFree(p);
            } catch (...) {
                /* fall through to buffer free */
            }
            msg.publish.props = nullptr;
        }
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}