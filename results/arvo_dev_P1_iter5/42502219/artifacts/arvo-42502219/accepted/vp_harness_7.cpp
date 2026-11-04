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
 * H3: MqttDecode_ConnectAck  (MQTT v5 CONNACK with properties)
 *
 * Route: build an MQTT v5 CONNACK container in-harness and hand it directly to
 * the public packet decoder MqttDecode_ConnectAck(). That function parses the
 * fixed header, then an ack-flags byte, then a reason code, then a Properties
 * length VBI, then calls MqttDecode_Props(), which recurses into
 * MqttDecode_Vbi(). The same root cause the PoC hit (props_len / buffer-
 * remaining math wrapping to a huge word32 handed to Vbi) is reachable here on
 * the CONNACK branch, a path no accepted harness exercises.
 *
 * We let the fuzzer own:
 *   - the fixed-header remaining-length byte(s)
 *   - the ack flags byte and reason code byte
 *   - the Properties length VBI (props_len)
 *   - the property payload bytes (identifier VBI + typed data)
 *
 * We do NOT clamp any of these to "safe" values: props_len is allowed to
 * exceed the real buffer, which is exactly the condition under test.
 *
 * The recorded PoC bytes flow straight into the packet buffer with no
 * re-encoding: first byte selects the packet-type nibble container, the
 * remainder is spliced verbatim as the body, preserving the PoC's byte->API
 * mapping into the shared Vbi/Props sink.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /*
     * Build a CONNACK container. Layout emitted:
     *   [0] fixed header type/flags = 0x20 (CONNECT_ACK)
     *   [1..] remaining-length VBI  (taken from fuzz bytes, unclamped)
     *   then the variable header + payload bytes (ack flags, reason code,
     *        props_len VBI, property bytes) taken verbatim from fuzz bytes.
     *
     * We allocate a buffer sized exactly to the data we place in it, so ASAN
     * can catch any read past the true end when the length math wraps.
     */

    /* Body = everything the fuzzer gives us after the first byte, which we
     * repurpose as part of the remaining-length region. Splice verbatim. */
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Cap to keep per-input work small and bounded. */
    if (body_len > 4096) {
        body_len = 4096;
    }

    /* Total packet = 1 (type byte) + body. We write the fixed header type
     * ourselves (0x20) and let the fuzzer's first body bytes serve as the
     * remaining-length VBI and the rest as the variable header/props. */
    size_t pkt_len = 1 + body_len;

    uint8_t *pkt = (uint8_t*)malloc(pkt_len);
    if (pkt == nullptr) {
        return 0;
    }

    pkt[0] = 0x20; /* MQTT_PACKET_TYPE_CONNECT_ACK << 4 */
    memcpy(pkt + 1, body, body_len);

    /* Decode directly via the public API into MqttDecode_ConnectAck, which
     * reaches MqttDecode_Vbi / MqttDecode_Props along the CONNACK path. */
    MqttConnectAck connect_ack;
    memset(&connect_ack, 0, sizeof(connect_ack));
#ifdef WOLFMQTT_V5
    /* Force v5 so the properties block (and thus Vbi/Props) is parsed. */
    connect_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttDecode_ConnectAck(pkt, (int)pkt_len, &connect_ack);

#ifdef WOLFMQTT_V5
    /* If properties were allocated, free them (library owns the structs). */
    if (rc >= 0 && connect_ack.props != NULL) {
        MqttProps_Free(connect_ack.props);
        connect_ack.props = NULL;
    }
#endif
    (void)rc;

    /*
     * Exploration around the anchor: re-run the SAME spliced body through a
     * sibling decoder in the region (DISCONNECT) that makes the identical
     * buffer-remaining assumption via MqttDecode_Props/Vbi. This drives the
     * same fuzzed bytes down a second route before returning, so on the fixed
     * build the fuzzer explores both CONNACK and DISCONNECT entry paths.
     */
    {
        uint8_t *dpkt = (uint8_t*)malloc(pkt_len);
        if (dpkt != nullptr) {
            dpkt[0] = 0xE0; /* MQTT_PACKET_TYPE_DISCONNECT << 4 */
            memcpy(dpkt + 1, body, body_len);

            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
#ifdef WOLFMQTT_V5
            disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int drc = MqttDecode_Disconnect(dpkt, (int)pkt_len, &disc);
#ifdef WOLFMQTT_V5
            if (drc >= 0 && disc.props != NULL) {
                MqttProps_Free(disc.props);
                disc.props = NULL;
            }
#endif
            (void)drc;
            free(dpkt);
        }
    }

    free(pkt);
    return 0;
}