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
 * Root-cause probe for the MqttDecode_Vbi / MqttDecode_Props OOB read reached
 * through MqttDecode_Disconnect (and its sibling parsers) via MqttClient_WaitMessage.
 *
 * Root cause: MqttDecode_Props advances `buf` and decrements `prop_len` using
 * the length returned by sub-decoders (MqttDecode_Num/Int/String/Vbi) WITHOUT
 * re-validating that the remaining buffer still holds those bytes. The VBI call
 * inside the property loop is passed (buf_len - (buf - pbuf)) which can already
 * be negative (wraps to huge word32) once earlier fields over-consumed, so
 * MqttDecode_Vbi's `buf_len < rc + 1` guard is defeated and it reads past the
 * end of the fixed-size rx_buf.
 *
 * Strategy:
 *   - Keep the reference harness's bytes->rx_buf mapping: the fuzzed data IS the
 *     raw MQTT packet bytes delivered to the client's recv callback, exactly as
 *     MqttPacket_Read / MqttClient_DecodePacket consume it.
 *   - EXPLORE first: drive the same bytes directly through several sibling
 *     decoders that route into MqttDecode_Props/MqttDecode_Vbi (Publish,
 *     PublishResp, ConnectAck, Auth, UnsubscribeAck, SubscribeAck, Disconnect)
 *     each with an independent object + an invariant oracle, BEFORE anchoring on
 *     MqttClient_WaitMessage which reproduces the known path.
 *   - ORACLE: any decoder that returns success (rc >= 0) must report a consumed
 *     length that does not exceed the buffer it was handed. A correct parser can
 *     never claim to have consumed more bytes than exist.
 */

static int g_recv_pos;
static const uint8_t* g_recv_data;
static int g_recv_len;

static int mqtt_connect_cb(void *ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    int avail = g_recv_len - g_recv_pos;
    if (avail <= 0) {
        /* Signal EOF/timeout rather than looping forever */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    int n = (buf_len < avail) ? buf_len : avail;
    memcpy(buf, g_recv_data + g_recv_pos, n);
    g_recv_pos += n;
    return n;
}

static int mqtt_write_cb(void *ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    return buf_len; /* pretend all written */
}

static int mqtt_disconnect_cb(void *ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Invariant oracle: a successful decode must not claim to have consumed more
 * than the buffer provided. */
static void check_consumed(const char* who, int rc, int buf_len) {
    if (rc >= 0 && rc > buf_len) {
        fprintf(stderr,
            "[oracle:consumed_overrun] %s returned rc=%d > buf_len=%d\n",
            who, rc, buf_len);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    if (size > 65535) size = 65535; /* keep rx buffers sane */

    const int blen = (int)size;

    /*
     * ---- EXPLORE: sibling decoders on a heap copy of the raw bytes ----
     * Each gets its own fixed-size heap buffer sized exactly to the input so
     * ASan brackets any over-read precisely (mirrors the recorded allocation in
     * the reference harness's Initialize()).
     */
    {
        byte* b = (byte*)malloc(size);
        if (b) {
            memcpy(b, data, size);

            /* Publish -> MqttDecode_Props */
            {
                MqttPublish pub;
                memset(&pub, 0, sizeof(pub));
            #ifdef WOLFMQTT_V5
                pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                int rc = MqttDecode_Publish(b, blen, &pub);
                check_consumed("MqttDecode_Publish", rc, blen);
            #ifdef WOLFMQTT_V5
                if (pub.props) MqttProps_Free(pub.props);
            #endif
            }

            /* PublishResp family -> MqttDecode_Props */
            {
                const byte resp_types[] = {
                    MQTT_PACKET_TYPE_PUBLISH_ACK,
                    MQTT_PACKET_TYPE_PUBLISH_REC,
                    MQTT_PACKET_TYPE_PUBLISH_REL,
                    MQTT_PACKET_TYPE_PUBLISH_COMP,
                };
                for (size_t i = 0; i < sizeof(resp_types); i++) {
                    memcpy(b, data, size);
                    MqttPublishResp pr;
                    memset(&pr, 0, sizeof(pr));
                #ifdef WOLFMQTT_V5
                    pr.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
                #endif
                    int rc = MqttDecode_PublishResp(b, blen, resp_types[i], &pr);
                    check_consumed("MqttDecode_PublishResp", rc, blen);
                #ifdef WOLFMQTT_V5
                    if (pr.props) MqttProps_Free(pr.props);
                #endif
                }
            }

            /* ConnectAck -> MqttDecode_Vbi + MqttDecode_Props */
            {
                memcpy(b, data, size);
                MqttConnectAck ack;
                memset(&ack, 0, sizeof(ack));
            #ifdef WOLFMQTT_V5
                ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                int rc = MqttDecode_ConnectAck(b, blen, &ack);
                check_consumed("MqttDecode_ConnectAck", rc, blen);
            #ifdef WOLFMQTT_V5
                if (ack.props) MqttProps_Free(ack.props);
            #endif
            }

        #ifdef WOLFMQTT_V5
            /* Auth -> MqttDecode_Vbi + MqttDecode_Props */
            {
                memcpy(b, data, size);
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                int rc = MqttDecode_Auth(b, blen, &auth);
                check_consumed("MqttDecode_Auth", rc, blen);
                if (auth.props) MqttProps_Free(auth.props);
            }
        #endif

            /* UnsubscribeAck -> MqttDecode_Vbi + MqttDecode_Props */
            {
                memcpy(b, data, size);
                MqttUnsubscribeAck uack;
                memset(&uack, 0, sizeof(uack));
            #ifdef WOLFMQTT_V5
                uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                int rc = MqttDecode_UnsubscribeAck(b, blen, &uack);
                check_consumed("MqttDecode_UnsubscribeAck", rc, blen);
            #ifdef WOLFMQTT_V5
                if (uack.props) MqttProps_Free(uack.props);
            #endif
            }

            /* SubscribeAck -> MqttDecode_Props */
            {
                memcpy(b, data, size);
                MqttSubscribeAck sack;
                memset(&sack, 0, sizeof(sack));
            #ifdef WOLFMQTT_V5
                sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                int rc = MqttDecode_SubscribeAck(b, blen, &sack);
                check_consumed("MqttDecode_SubscribeAck", rc, blen);
            #ifdef WOLFMQTT_V5
                if (sack.props) MqttProps_Free(sack.props);
            #endif
            }

            /* Disconnect -> the exact innermost path of the recorded crash */
            {
                memcpy(b, data, size);
                MqttDisconnect disc;
                memset(&disc, 0, sizeof(disc));
            #ifdef WOLFMQTT_V5
                disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                int rc = MqttDecode_Disconnect(b, blen, &disc);
                check_consumed("MqttDecode_Disconnect", rc, blen);
            #ifdef WOLFMQTT_V5
                if (disc.props) MqttProps_Free(disc.props);
            #endif
            }

            free(b);
        }
    }

    /*
     * ---- ANCHOR: reproduce the recorded call path via the public client API ----
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType -> MqttPacket_Read ->
     * MqttClient_DecodePacket -> MqttDecode_Disconnect -> ...Props -> ...Vbi.
     * The fuzzed bytes are fed verbatim through the recv callback, matching the
     * reference harness's recorded-packet delivery.
     */
    {
        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = mqtt_connect_cb;
        net.read    = mqtt_recv_cb;
        net.write   = mqtt_write_cb;
        net.disconnect = mqtt_disconnect_cb;
        net.context = &client;

        /* Fixed rx/tx buffers sized to the packet; ASan brackets over-reads. */
        int rx_len = blen;
        if (rx_len < 16) rx_len = 16;
        byte* rx_buf = (byte*)malloc(rx_len);
        byte* tx_buf = (byte*)malloc(1024);
        if (rx_buf && tx_buf) {
            int rc = MqttClient_Init(&client, &net, NULL,
                                     tx_buf, 1024,
                                     rx_buf, rx_len,
                                     1000);
            if (rc == MQTT_CODE_SUCCESS) {
            #ifdef WOLFMQTT_V5
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                g_recv_data = data;
                g_recv_len  = blen;
                g_recv_pos  = 0;

                /* Drive the recorded crash path. */
                (void)MqttClient_WaitMessage(&client, 1000);
            }
        }

        if (rx_buf) free(rx_buf);
        if (tx_buf) free(tx_buf);
    }

    return 0;
}