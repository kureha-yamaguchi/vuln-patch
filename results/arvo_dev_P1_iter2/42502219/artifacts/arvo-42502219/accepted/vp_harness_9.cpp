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
 * Root-cause probe for the MqttDecode_Vbi heap-buffer-overflow.
 *
 * The crash is reached via MqttClient_WaitMessage -> ... -> MqttDecode_Disconnect
 * -> MqttDecode_Props -> MqttDecode_Vbi, where a loosely-validated prop_len /
 * buf_len lets MqttDecode_Vbi walk off the end of the rx buffer.
 *
 * This harness opens a DIFFERENT route into the same region: it feeds the fuzzed
 * bytes directly into the standalone packet decoders (MqttDecode_Ping,
 * MqttDecode_SubscribeAck, MqttDecode_UnsubscribeAck, MqttDecode_Disconnect),
 * each of which flows into MqttDecode_Props / MqttDecode_Vbi with its own
 * remain_len / props_len bookkeeping. A selector byte chooses which decoder to
 * drive, so mutations of the PoC explore several sibling entry paths that the
 * fix (if it patched only the WaitMessage path) may not have hardened.
 *
 * It also includes a metamorphic oracle on the VBI codec itself — the exact
 * primitive at the heart of the bug — checking encode/decode round-trip.
 */

/* Oracle: MqttEncode_Vbi followed by MqttDecode_Vbi must reproduce the value,
 * and the decoded consumed-length must equal the encoded length. Only values in
 * the MQTT VBI-representable range are checked. */
static void vbi_roundtrip_oracle(word32 value) {
    if (value > 268435455UL) /* max 4-byte VBI */
        return;

    byte enc[8];
    memset(enc, 0, sizeof(enc));
    int enc_len = MqttEncode_Vbi(enc, value);
    if (enc_len <= 0 || enc_len > 4)
        return; /* library declined to encode; nothing to assert */

    word32 dec_value = 0xFFFFFFFFUL;
    /* Give the decoder exactly the bytes that were encoded, so a correct
     * decoder must stop within bounds. */
    int dec_len = MqttDecode_Vbi(enc, &dec_value, (word32)enc_len);

    if (dec_len < 0)
        return; /* decode error: don't assert on rejected input */

    if (dec_len != enc_len) {
        fprintf(stderr,
            "[oracle:vbi_len] encode produced %d bytes but decode consumed %d "
            "for value %u\n", enc_len, dec_len, (unsigned)value);
        std::abort();
    }
    if (dec_value != value) {
        fprintf(stderr,
            "[oracle:vbi_value] round-trip mismatch: in=%u out=%u\n",
            (unsigned)value, (unsigned)dec_value);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* First byte selects which sibling decoder route to drive. The remaining
     * bytes are the raw packet payload fed verbatim into the decoder (same
     * bytes-to-API mapping as the reference harness: no re-encoding). */
    const uint8_t selector = data[0];

    const uint8_t *payload = data + 1;
    const size_t payload_len = size - 1;

    /* Copy payload into an exactly-sized heap buffer so ASan can see any
     * out-of-bounds read performed by the decoder (mirrors the rx_buf the real
     * client hands to MqttClient_DecodePacket). */
    byte *rx_buf = (byte*)malloc(payload_len ? payload_len : 1);
    if (rx_buf == NULL)
        return 0;
    if (payload_len)
        memcpy(rx_buf, payload, payload_len);

    const int rx_len = (int)payload_len;

    switch (selector % 5) {
        case 0: {
            /* Direct replay of the anchored crash site via the standalone
             * public decoder (not through MqttClient_WaitMessage). */
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(rx_buf, rx_len, &disc);
            if (rc >= 0 && disc.props != NULL) {
                MqttProps_Free(disc.props);
            }
            break;
        }
        case 1: {
            /* Sibling: SubscribeAck also funnels into MqttDecode_Props. */
            MqttSubscribeAck sack;
            memset(&sack, 0, sizeof(sack));
        #ifdef WOLFMQTT_V5
            sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_SubscribeAck(rx_buf, rx_len, &sack);
            if (rc >= 0 && sack.props != NULL) {
                MqttProps_Free(sack.props);
            }
            break;
        }
        case 2: {
            /* Sibling: UnsubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi. */
            MqttUnsubscribeAck uack;
            memset(&uack, 0, sizeof(uack));
        #ifdef WOLFMQTT_V5
            uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_UnsubscribeAck(rx_buf, rx_len, &uack);
            if (rc >= 0 && uack.props != NULL) {
                MqttProps_Free(uack.props);
            }
            break;
        }
        case 3: {
            /* Sibling: Ping decode exercises FixedHeader/Vbi parsing too. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttDecode_Ping(rx_buf, rx_len, &ping);
            break;
        }
        case 4: {
            /* Drive MqttDecode_Vbi directly on the raw payload with an
             * attacker-controlled buf_len — the exact read that overflows.
             * buf_len is derived from the input so mutations can claim more
             * bytes than the buffer actually holds, matching the root cause
             * (buf_len larger than the real allocation). */
            if (payload_len >= 1) {
                word32 claimed = (word32)rx_buf[0]; /* 0..255 */
                word32 value = 0;
                (void)MqttDecode_Vbi(rx_buf, &value, claimed);
            }
            break;
        }
    }

    /* Metamorphic oracle on the VBI codec primitive itself, seeded from the
     * fuzzed bytes. Runs on the fixed build after the above returns cleanly. */
    if (payload_len >= 4) {
        word32 v = ((word32)payload[0]) |
                   ((word32)payload[1] << 8) |
                   ((word32)payload[2] << 16) |
                   ((word32)payload[3] << 24);
        vbi_roundtrip_oracle(v & 0x0FFFFFFFUL); /* clamp into VBI range */
    }

    free(rx_buf);
    return 0;
}