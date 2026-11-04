#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H3: MqttDecode_Publish (MQTT v5 PUBLISH).
 *
 * This harness drives a v5 PUBLISH frame directly into MqttDecode_Publish,
 * the public decode entry point, instead of reaching the decoders through
 * MqttClient_WaitMessage.  The PoC (a 0x4x DISCONNECT) is carried by splicing
 * the fuzzed bytes into a PUBLISH container; mutations of the PoC drive the
 * QoS bits, topic length, packet id, props VBI and property lengths.
 *
 * Route taken (none of the accepted harnesses enter here):
 *   MqttDecode_Publish -> MqttDecode_Vbi / MqttDecode_Props -> MqttDecode_Vbi
 *
 * The property-length VBI and per-property lengths are NOT clamped: the whole
 * fuzz range is handed to the library so the unchecked prop_len / buf_len wrap
 * in MqttDecode_Props can fire from this call path.
 */

/* MqttDecode_Publish needs the publish object's protocol_level set to v5,
 * and MqttDecode_Publish is a public function (declared in mqtt_packet.h). */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* Carve the controlling fields from the fuzz bytes. */
    const uint8_t qos_sel   = data[0] & 0x06;      /* QoS bits in flags nibble */
    const uint8_t dup_ret   = data[0] & 0x09;      /* dup + retain bits */
    size_t off = 1;

    /* topic length (big-endian 16-bit), taken straight from the fuzz input */
    word16 topic_len = (word16)((data[off] << 8) | data[off + 1]);
    off += 2;

    /* The remaining fuzz bytes form the PUBLISH variable header + payload
     * body, exactly as the net stream would deliver them.  We do not
     * re-encode or clamp any of them. */
    const uint8_t *body = data + off;
    size_t body_len = size - off;

    /* Build an in-memory PUBLISH packet:
     *   [fixed header byte][remaining-length VBI][variable header + payload]
     * The variable header body is composed from the fuzzed bytes:
     *   [topic len MSB][topic len LSB][topic ...][packet id (QoS>0)]
     *   [props VBI][properties ...][payload ...]
     *
     * We splice the fuzzed body in verbatim after a 2-byte topic-length
     * field so the fuzzer owns the topic length, packet id, props_len and
     * every property byte.
     */

    /* fixed header type/flags nibble: PUBLISH = 0x30, OR in fuzzed flag bits */
    byte type_flags =
        (byte)((MQTT_PACKET_TYPE_PUBLISH << MQTT_PACKET_TYPE_SHIFT) |
               qos_sel | dup_ret);

    /* Assemble variable-header + payload: topic-len field then fuzzed body. */
    size_t var_len = 2 + body_len;

    /* remaining length encoded as a VBI (up to 4 bytes). We honor the actual
     * assembled var_len so the container is self-consistent; the *property*
     * lengths inside the body remain attacker-controlled and unclamped,
     * which is where the root-cause wrap lives. */
    byte rl[4];
    int rl_len = 0;
    {
        word32 x = (word32)var_len;
        do {
            byte encByte = (byte)(x % 128);
            x /= 128;
            if (x > 0)
                encByte |= 0x80;
            rl[rl_len++] = encByte;
        } while (x > 0 && rl_len < 4);
    }

    size_t pkt_len = 1 + (size_t)rl_len + var_len;
    byte *pkt = (byte*)malloc(pkt_len);
    if (pkt == NULL)
        return 0;

    size_t p = 0;
    pkt[p++] = type_flags;
    memcpy(pkt + p, rl, rl_len);
    p += rl_len;
    /* topic length field (fuzzed) */
    pkt[p++] = (byte)(topic_len >> 8);
    pkt[p++] = (byte)(topic_len & 0xFF);
    /* remaining fuzzed body: topic string, packet id, props VBI, properties */
    memcpy(pkt + p, body, body_len);
    p += body_len;

    /* Drive the v5 PUBLISH decoder. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
    publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttDecode_Publish(pkt, (int)pkt_len, &publish);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (publish.props != NULL) {
        MqttProps_Free(publish.props);
    }
#endif

    free(pkt);
    return 0;
}