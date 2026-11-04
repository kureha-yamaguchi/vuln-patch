#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * Sibling-bug harness for the MqttDecode_Vbi heap-buffer-overflow.
 *
 * Root cause: MqttDecode_Vbi / MqttDecode_Props trust length fields
 * (remain_len, prop_len, VBI-encoded property identifiers, binary/string
 * lengths) and walk the rx buffer past its real end.  MqttDecode_Vbi's
 * own bound check uses the buf_len it is *handed*, which the callers
 * compute from attacker-controlled remain_len, so an over-long remain_len
 * (or a property body that overruns prop_len) reads past the heap buffer.
 *
 * The recorded PoC reaches this via the DISCONNECT path
 * (MqttClient_WaitMessage -> WaitType -> DecodePacket -> MqttDecode_Disconnect
 *  -> MqttDecode_Props -> MqttDecode_Vbi).
 *
 * The reference harness feeds the raw fuzz bytes into the client's rx buffer
 * through the MqttNet recv callback, then drives MqttClient_WaitMessage().
 * We keep that exact bytes-to-API mapping (the recv callback simply hands the
 * fuzz bytes to the client), so the recorded PoC remains a valid seed.
 *
 * We EXPLORE by also driving the same parsed rx buffer through the other
 * decode entry points that call the same MqttDecode_Props/Vbi code: the
 * decoder is selected by the MQTT packet type byte at the head of the input,
 * which the fuzzer's mutations will vary, so CONNECT_ACK / PUBLISH /
 * PUBLISH_RESP / SUBSCRIBE_ACK / UNSUBSCRIBE_ACK / AUTH / DISCONNECT
 * property-parsing paths are all reachable from the same seed.
 */

#ifndef MQTT_DEFAULT_BUF_SIZE
#define MQTT_DEFAULT_BUF_SIZE 1024
#endif

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Hand the fuzz bytes straight into the client's rx buffer, preserving the
 * reference harness's "bytes == wire data" mapping. */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedCtx* ctx = static_cast<FeedCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->pos >= ctx->size) {
        /* No more bytes: signal network error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->pos;
    size_t want  = static_cast<size_t>(buf_len);
    size_t n     = (want < avail) ? want : avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return static_cast<int>(n);
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < MQTT_PACKET_HEADER_MIN_SIZE) {
        return 0;
    }

    /* ---- Path A: drive the real client read/decode state machine ----
     * This is the exact path the PoC takes:
     *   MqttClient_WaitMessage -> WaitType -> MqttPacket_Read (via recv cb)
     *   -> MqttClient_DecodePacket -> MqttDecode_* -> MqttDecode_Props/Vbi
     * The packet-type byte at data[0] selects which decoder runs, so mutations
     * exercise every sibling decode path that shares MqttDecode_Props/Vbi.
     */
    {
        MqttClient client;
        MqttNet    net;
        FeedCtx    ctx;

        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        ctx.data = data;
        ctx.size = size;
        ctx.pos  = 0;

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = &ctx;

        /* Separate heap buffers so ASan precisely bounds rx reads
         * (mirrors fuzzer.cpp:406 allocation site named in the report). */
        byte* tx_buf = static_cast<byte*>(malloc(MQTT_DEFAULT_BUF_SIZE));
        byte* rx_buf = static_cast<byte*>(malloc(MQTT_DEFAULT_BUF_SIZE));

        if (tx_buf != nullptr && rx_buf != nullptr) {
            int rc = MqttClient_Init(&client, &net,
                                     /*msg_cb*/ nullptr,
                                     tx_buf, MQTT_DEFAULT_BUF_SIZE,
                                     rx_buf, MQTT_DEFAULT_BUF_SIZE,
                                     /*cmd_timeout_ms*/ 1000);
            if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
                /* Enable MQTT v5 so property (MqttDecode_Props) parsing runs,
                 * which is where MqttDecode_Vbi is invoked on the PoC path. */
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                /* The entry point from the crash stack. */
                (void)MqttClient_WaitMessage(&client, 1000);

                /* Re-entrant use: feed again from the start to exercise the
                 * state machine's non-BEGIN entry states with the same bytes. */
                ctx.pos = 0;
                (void)MqttClient_WaitMessage(&client, 1000);
            }
        }

        if (tx_buf) free(tx_buf);
        if (rx_buf) free(rx_buf);
    }

    /* ---- Path B: call the individual decoders directly on a tightly-sized
     * heap buffer. This hands MqttDecode_* a buffer whose real length equals
     * the fuzz input, so any trust of an internal remain_len/prop_len that
     * exceeds the true buffer bound overruns immediately (sharper ASan
     * bound than the 1KB client rx buffer above).  Same root cause, different
     * reach-in, covering siblings the client path might not select.
     */
    {
        byte* rx = static_cast<byte*>(malloc(size));
        if (rx != nullptr) {
            memcpy(rx, data, size);
            int rx_len = static_cast<int>(size);

            /* DISCONNECT: the exact decoder from the crash stack. */
            {
                MqttDisconnect disc;
                memset(&disc, 0, sizeof(disc));
                int r = MqttDecode_Disconnect(rx, rx_len, &disc);
#ifdef WOLFMQTT_V5
                if (r >= 0 && disc.props != NULL) {
                    MqttProps_Free(disc.props);
                }
#else
                (void)r;
#endif
            }

#ifdef WOLFMQTT_V5
            /* AUTH: another MqttDecode_Props/Vbi caller. */
            {
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                int r = MqttDecode_Auth(rx, rx_len, &auth);
                if (r >= 0 && auth.props != NULL) {
                    MqttProps_Free(auth.props);
                }
            }

            /* CONNECT_ACK: calls MqttDecode_Vbi + MqttDecode_Props. */
            {
                MqttConnectAck cack;
                memset(&cack, 0, sizeof(cack));
                cack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                int r = MqttDecode_ConnectAck(rx, rx_len, &cack);
                if (r >= 0 && cack.props != NULL) {
                    MqttProps_Free(cack.props);
                }
            }

            /* PUBLISH: property body via MqttDecode_Props. */
            {
                MqttPublish pub;
                memset(&pub, 0, sizeof(pub));
                pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                int r = MqttDecode_Publish(rx, rx_len, &pub);
                if (r >= 0 && pub.props != NULL) {
                    MqttProps_Free(pub.props);
                }
            }

            /* PUBLISH_RESP family: all call MqttDecode_Props. */
            {
                const byte resp_types[] = {
                    MQTT_PACKET_TYPE_PUBLISH_ACK,
                    MQTT_PACKET_TYPE_PUBLISH_REC,
                    MQTT_PACKET_TYPE_PUBLISH_REL,
                    MQTT_PACKET_TYPE_PUBLISH_COMP
                };
                for (size_t i = 0; i < sizeof(resp_types); ++i) {
                    MqttPublishResp resp;
                    memset(&resp, 0, sizeof(resp));
                    resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                    int r = MqttDecode_PublishResp(rx, rx_len, resp_types[i],
                                                   &resp);
                    if (r >= 0 && resp.props != NULL) {
                        MqttProps_Free(resp.props);
                    }
                }
            }

            /* SUBSCRIBE_ACK / UNSUBSCRIBE_ACK: also exercise MqttDecode_Props. */
            {
                MqttSubscribeAck sack;
                memset(&sack, 0, sizeof(sack));
                sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                int r = MqttDecode_SubscribeAck(rx, rx_len, &sack);
                if (r >= 0 && sack.props != NULL) {
                    MqttProps_Free(sack.props);
                }
            }
            {
                MqttUnsubscribeAck uack;
                memset(&uack, 0, sizeof(uack));
                uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                int r = MqttDecode_UnsubscribeAck(rx, rx_len, &uack);
                if (r >= 0 && uack.props != NULL) {
                    MqttProps_Free(uack.props);
                }
            }
#endif /* WOLFMQTT_V5 */

            free(rx);
        }
    }

    return 0;
}