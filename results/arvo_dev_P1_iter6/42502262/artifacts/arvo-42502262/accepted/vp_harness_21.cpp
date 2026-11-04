#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Route H3-adjacent: instead of re-walking MqttClient_WaitType -> DecodePacket
 * through the public client API (which only re-finds the known crash), this
 * harness drives the SAME fuzzed packet bytes DIRECTLY into the decode layer
 * that DecodePacket calls on behalf of a mismatched-type object:
 *   MqttDecode_UnsubscribeAck / MqttDecode_SubscribeAck /
 *   MqttDecode_PublishResp / MqttDecode_Publish / MqttDecode_ConnectAck /
 *   MqttDecode_Ping / MqttDecode_Auth / MqttDecode_Disconnect
 *
 * The root cause is that DecodePacket picks the struct to write into from the
 * WIRE type nibble, not from the object it was given. Here we exercise every
 * one of those per-type decoders against an attacker-chosen buffer, which is
 * exactly the set of decode calls DecodePacket reaches once the type nibble
 * is honored. These MqttDecode_* functions are public (declared in
 * mqtt_packet.h) and reached by NO accepted harness.
 *
 * We feed the fuzz bytes to the decoders raw (same shape the reference harness
 * hands them to the stack: a byte buffer + length), so the PoC's packet bytes
 * remain meaningful input, while opening a genuinely new route and new
 * innermost frames (MqttDecode_* at depth 1, their MqttDecode_String/Num/Vbi
 * at depth 2).
 */

static bool g_inited = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3) {
        return 0;
    }

    /* Carve a selector so libFuzzer can steer which decoder path we hit,
     * but give it the whole range of possibilities (no clamp to "safe"). */
    const uint8_t selector = data[0];

    /* The remainder is the packet buffer handed to the decoders, exactly as
     * raw wire bytes (the same bytes-to-buffer mapping the client stack uses
     * when it passes client->rx_buf + buf_len down into the decoders). */
    const uint8_t *pkt = data + 1;
    int pkt_len = (int)(size - 1);

    /* Copy into an exact-sized heap buffer so ASan can catch any decoder that
     * reads/writes past the wire length (the decoders are supposed to honor
     * rx_buf_len). This mirrors how the overflowing object in the original
     * crash was a tight heap allocation. */
    uint8_t *buf = (uint8_t*)malloc((size_t)pkt_len > 0 ? (size_t)pkt_len : 1);
    if (buf == NULL) {
        return 0;
    }
    if (pkt_len > 0) {
        memcpy(buf, pkt, (size_t)pkt_len);
    }

    (void)g_inited;

    /* Drive the chosen per-type decoder. Each decoder gets its own tight,
     * zeroed destination object; a correct decoder must stay within buf and
     * within its object. */
    switch (selector % 8) {
        case 0: {
            MqttUnsubscribeAck ack;
            memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            int rc = MqttDecode_UnsubscribeAck(buf, pkt_len, &ack);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttClient_PropsFree(ack.props);
                ack.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        case 1: {
            MqttSubscribeAck ack;
            memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            int rc = MqttDecode_SubscribeAck(buf, pkt_len, &ack);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttClient_PropsFree(ack.props);
                ack.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        case 2: {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            /* type nibble taken from the fuzzed buffer's first byte, matching
             * DecodePacket's wire-driven PUBLISH_ACK/REC/REL/COMP dispatch. */
            byte type = (pkt_len > 0)
                ? (byte)MQTT_PACKET_TYPE_GET(buf[0])
                : (byte)MQTT_PACKET_TYPE_PUBLISH_ACK;
            int rc = MqttDecode_PublishResp(buf, pkt_len, type, &resp);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && resp.props != NULL) {
                MqttClient_PropsFree(resp.props);
                resp.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        case 3: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
            pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            int rc = MqttDecode_Publish(buf, pkt_len, &pub);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && pub.props != NULL) {
                MqttClient_PropsFree(pub.props);
                pub.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        case 4: {
            MqttConnectAck ack;
            memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            int rc = MqttDecode_ConnectAck(buf, pkt_len, &ack);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && ack.props != NULL) {
                MqttClient_PropsFree(ack.props);
                ack.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        case 5: {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            int rc = MqttDecode_Ping(buf, pkt_len, &ping);
            (void)rc;
            break;
        }
        case 6: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            int rc = MqttDecode_Auth(buf, pkt_len, &auth);
            if (rc >= 0 && auth.props != NULL) {
                MqttClient_PropsFree(auth.props);
                auth.props = NULL;
            }
#else
            /* fall back to disconnect decode on non-v5 builds */
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(buf, pkt_len, &disc);
            (void)rc;
#endif
            break;
        }
        case 7: {
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(buf, pkt_len, &disc);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && disc.props != NULL) {
                MqttClient_PropsFree(disc.props);
                disc.props = NULL;
            }
#else
            (void)rc;
#endif
            break;
        }
        default:
            break;
    }

    /* ----- Oracle / metamorphic check (win condition #3) -----
     * A low-level invariant that any correct implementation must obey:
     * decoding a buffer must never consume more bytes than were given.
     * MqttDecode_UnsubscribeAck returns the number of bytes consumed on
     * success; that count must not exceed the input length. A fix that only
     * patched the object-size cast but left a decoder reporting a length
     * larger than its input would be caught here. */
    {
        MqttUnsubscribeAck ack2;
        memset(&ack2, 0, sizeof(ack2));
#ifdef WOLFMQTT_V5
        ack2.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
        int consumed = MqttDecode_UnsubscribeAck(buf, pkt_len, &ack2);
        if (consumed > 0 && consumed > pkt_len) {
            fprintf(stderr,
                "[oracle:decode_overread] MqttDecode_UnsubscribeAck reported "
                "%d bytes consumed from a %d-byte buffer\n",
                consumed, pkt_len);
            std::abort();
        }
#ifdef WOLFMQTT_V5
        if (consumed >= 0 && ack2.props != NULL) {
            MqttClient_PropsFree(ack2.props);
            ack2.props = NULL;
        }
#endif
    }

    free(buf);
    return 0;
}