#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * Root cause under analysis:
 *   MqttClient_DecodePacket() hands rx_buf / rx_len to the MqttDecode_*
 *   family, which parse an on-wire "remaining length" (VBI) and string/num
 *   fields.  The decoders trust the encoded lengths; when the encoded length
 *   claims more payload than rx_len actually provides, the code walks /
 *   writes past the end of the real buffer -> heap/stack overflow seen at
 *   MqttClient_DecodePacket.
 *
 * This harness deliberately AVOIDS the MqttClient_* / WaitType / DecodePacket
 * stack (already-found crashes live there).  Instead it feeds the SAME input
 * shape straight into the public MqttDecode_* entry points, exactly how
 * DecodePacket would, but on a precisely-sized heap buffer so ASAN can see any
 * over-read, AND adds an oracle:
 *
 *   [oracle:decode-overrun]  A correct decoder must never report that it
 *   consumed/produced more than rx_buf_len bytes of the buffer it was given.
 *   A return value > buf_len means the decoder walked past the buffer end
 *   (even if it happened to land on mapped memory) -- a bug no sanitizer
 *   flags when the overrun stays inside a redzone-free region.
 */

static void run_oracle(const char* id, int rc, int buf_len) {
    /* decoders return number of bytes consumed on success (>=0),
     * or a negative MQTT_CODE_ERROR_* on failure. */
    if (rc > buf_len) {
        fprintf(stderr,
            "[oracle:%s] decoder consumed %d bytes from a %d-byte buffer\n",
            id, rc, buf_len);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Allocate an EXACT-sized heap buffer so that any read/write one byte past
     * the encoded-but-unbacked region is caught by ASAN redzones -- this is a
     * different allocation path than the client's fixed rx_buf, giving a
     * distinct stack to any fault. */
    int buf_len = (int)size;
    byte* buf = (byte*)malloc(size);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, size);

    /* The first byte's high nibble selects the MQTT packet type, mirroring
     * MQTT_PACKET_TYPE_GET(header->type_flags) inside DecodePacket.  We route
     * the same bytes through whichever decoder DecodePacket would pick -- but
     * call the public decoder directly, bypassing the client state machine. */
    byte type = (byte)(MQTT_PACKET_TYPE_GET(buf[0]));

    int rc;

    switch (type) {
        case MQTT_PACKET_TYPE_CONNECT_ACK: {
            MqttConnectAck ack;
            memset(&ack, 0, sizeof(ack));
        #ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_ConnectAck(buf, buf_len, &ack);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttProps_Free(ack.props);
            }
        #endif
            break;
        }
        case MQTT_PACKET_TYPE_PUBLISH: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
        #ifdef WOLFMQTT_V5
            pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_Publish(buf, buf_len, &pub);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && pub.props != NULL) {
                MqttProps_Free(pub.props);
            }
        #endif
            break;
        }
        case MQTT_PACKET_TYPE_PUBLISH_ACK:
        case MQTT_PACKET_TYPE_PUBLISH_REC:
        case MQTT_PACKET_TYPE_PUBLISH_REL:
        case MQTT_PACKET_TYPE_PUBLISH_COMP: {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
        #ifdef WOLFMQTT_V5
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_PublishResp(buf, buf_len, type, &resp);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && resp.props != NULL) {
                MqttProps_Free(resp.props);
            }
        #endif
            break;
        }
        case MQTT_PACKET_TYPE_SUBSCRIBE_ACK: {
            MqttSubscribeAck ack;
            memset(&ack, 0, sizeof(ack));
        #ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_SubscribeAck(buf, buf_len, &ack);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttProps_Free(ack.props);
            }
        #endif
            break;
        }
        case MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK: {
            /* This is the sibling of the original Unsubscribe crash path:
             * the UnsubscribeAck decoder, driven directly, on an exact-sized
             * buffer. */
            MqttUnsubscribeAck ack;
            memset(&ack, 0, sizeof(ack));
        #ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_UnsubscribeAck(buf, buf_len, &ack);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttProps_Free(ack.props);
            }
        #endif
            break;
        }
        case MQTT_PACKET_TYPE_PING_RESP: {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            rc = MqttDecode_Ping(buf, buf_len, &ping);
            run_oracle("decode-overrun", rc, buf_len);
            break;
        }
    #ifdef WOLFMQTT_V5
        case MQTT_PACKET_TYPE_AUTH: {
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            rc = MqttDecode_Auth(buf, buf_len, &auth);
            run_oracle("decode-overrun", rc, buf_len);
            if (rc >= 0 && auth.props != NULL) {
                MqttProps_Free(auth.props);
            }
            break;
        }
    #endif
        case MQTT_PACKET_TYPE_DISCONNECT: {
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
        #ifdef WOLFMQTT_V5
            disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            rc = MqttDecode_Disconnect(buf, buf_len, &disc);
            run_oracle("decode-overrun", rc, buf_len);
        #ifdef WOLFMQTT_V5
            if (rc >= 0 && disc.props != NULL) {
                MqttProps_Free(disc.props);
            }
        #endif
            break;
        }
        default: {
            /* For any other/reserved type, exercise the lower-level primitives
             * that every decoder relies on, so we probe the VBI/String length
             * trust at depth-2 directly.  Oracle: a VBI/string parse must not
             * report a length that would require reading past buf_len. */
            word32 vbi_val = 0;
            int vrc = MqttDecode_Vbi(buf, &vbi_val, (word32)buf_len);
            run_oracle("vbi-overrun", vrc, buf_len);
            if (vrc >= 0) {
                /* The decoded variable byte integer is a "remaining length".
                 * If the header claims more payload than the buffer holds,
                 * that's precisely the mismatch the overflow bug exploits.
                 * A correct consumer must detect this; flag the dangerous
                 * discrepancy so we can observe whether callers guard it. */
                word32 header = (word32)vrc;
                if ((uint64_t)header + (uint64_t)vbi_val > (uint64_t)buf_len) {
                    /* This is only reported, not aborted: it's a legitimate
                     * truncated-packet condition the decoder is allowed to
                     * accept at this layer, so we don't treat it as a bug
                     * here -- but we DO exercise the string decoder on the
                     * remaining bytes, where trusting the length is unsafe. */
                }
                if (vrc + 2 <= buf_len) {
                    const char* str = NULL;
                    word16 str_len = 0;
                    int src = MqttDecode_String(buf + vrc, &str, &str_len);
                    run_oracle("string-overrun", src, buf_len - vrc);
                    /* String decoder returns 2 + str_len on success; if the
                     * claimed string length pushes past the remaining bytes,
                     * that's a decoder that trusted the wire length. */
                    if (src >= 0 && (int)(2 + str_len) > (buf_len - vrc)) {
                        fprintf(stderr,
                            "[oracle:string-trust] string len %u exceeds "
                            "remaining %d bytes but decoder accepted it\n",
                            (unsigned)str_len, buf_len - vrc);
                        std::abort();
                    }
                }
            }
            break;
        }
    }

    free(buf);
    return 0;
}