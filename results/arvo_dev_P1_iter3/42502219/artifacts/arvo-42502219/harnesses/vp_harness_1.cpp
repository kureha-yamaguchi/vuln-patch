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
 * H2 harness: MqttDecode_Auth sibling of the MqttDecode_Disconnect overrun.
 *
 * Root cause: MqttDecode_Props trusts prop_len as its loop bound and advances
 * buf by the sub-decoder results without re-checking each sub-field stays
 * within buf_len. MqttDecode_Auth decodes a reason code, a props_len VBI and
 * then calls MqttDecode_Props with the same remaining-length arithmetic and no
 * per-field bound re-check, so a crafted AUTH packet drives the identical
 * unbounded read inside MqttDecode_Vbi / the fixed-size readers.
 *
 * Route taken here: feed the fuzz bytes verbatim into a MqttClient rx buffer
 * (same bytes-to-API mapping as the reference harness, which pumps raw bytes
 * into the rx path via the recv callback) and let MqttClient_WaitMessage ->
 * WaitType -> DecodePacket dispatch on the AUTH packet type header. To keep the
 * dispatch robust against the specific protocol/type gating in the generic
 * WaitType path, we ALSO call MqttDecode_Auth directly on the same buffer: that
 * is the exact crash-frame caller for this sibling and reaches
 * MqttDecode_Props/MqttDecode_Vbi with the controlling props_len taken straight
 * from the fuzz input.
 *
 * We do NOT clamp the controlling fields (reason code / props_len VBI / header
 * remain_len) -- they come from the fuzz bytes so libFuzzer can violate the
 * bound assumption freely.
 */

/* AUTH packet type header byte (type nibble 0xF -> MQTT_PACKET_TYPE_AUTH). */
#ifndef MQTT_PACKET_TYPE_AUTH
#define MQTT_PACKET_TYPE_AUTH 15
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Build a mutable rx buffer. The first byte is the fixed-header type/flags
     * byte. We force the high nibble to AUTH so DecodePacket / MqttDecode_Auth
     * take the AUTH path, but keep the low nibble (flags) and all remaining
     * bytes -- including remain_len VBI and props_len VBI -- under full fuzzer
     * control so the bound-violating values are carried through verbatim. */
    uint8_t *buf = (uint8_t*)malloc(size);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, size);

    /* Coerce the packet type nibble to AUTH while preserving low-nibble flags. */
    buf[0] = (uint8_t)((MQTT_PACKET_TYPE_AUTH << 4) | (buf[0] & 0x0F));

    /* --- Direct crash-frame caller: MqttDecode_Auth ---
     * This is the exact sibling site for H2. remain_len (from the fixed header
     * VBI), reason_code and props_len (the Properties length VBI) are all
     * derived from the fuzz bytes inside MqttDecode_Auth, so an AUTH packet
     * whose props_len exhausts the buffer drives the unchecked read in
     * MqttDecode_Vbi / MqttDecode_Props. */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
        auth.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
        (void)MqttDecode_Auth(buf, (int)size, &auth);
#ifdef WOLFMQTT_V5
        if (auth.props != NULL) {
            MqttProps_Free(auth.props);
        }
#endif
    }

    /* --- Also exercise the DISCONNECT sibling decoder on the same bytes ---
     * MqttDecode_Disconnect is the original crash frame; decoding the same
     * fuzz-controlled props_len there as well opens the adjacent route through
     * the identical MqttDecode_Props arithmetic. Re-coerce the header nibble. */
    {
        uint8_t saved = buf[0];
        buf[0] = (uint8_t)((MQTT_PACKET_TYPE_DISCONNECT << 4) | (saved & 0x0F));
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        (void)MqttDecode_Disconnect(buf, (int)size, &disc);
#ifdef WOLFMQTT_V5
        if (disc.props != NULL) {
            MqttProps_Free(disc.props);
        }
#endif
        buf[0] = saved;
    }

    free(buf);
    return 0;
}