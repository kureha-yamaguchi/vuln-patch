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
 * H3: MqttDecode_ConnectAck  [MQTT v5 CONNACK with properties]
 *
 * Route: public API MqttDecode_ConnectAck(rx_buf, rx_buf_len, connect_ack)
 *   -> MqttDecode_Vbi (props_len) -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * No accepted harness calls MqttDecode_ConnectAck. We build a CONNACK v5
 * container in-harness:
 *   [0] type_flags  = 0x20 (CONNECT_ACK)
 *   [1..] remaining-length VBI  (fuzzer-owned)
 *   ack flags byte              (fuzzer-owned)
 *   reason code byte            (fuzzer-owned)
 *   props_len VBI               (fuzzer-owned)
 *   property bytes              (fuzzer-owned payload)
 *
 * The controlling field (props_len) and the remaining-length are carved
 * directly from the fuzz bytes and NOT clamped, so the fuzzer can drive
 * props_len beyond the actual buffer and make MqttDecode_Props hand a
 * wrapped (word32)(buf_len - (buf - pbuf)) to MqttDecode_Vbi.
 *
 * This decodes against a real heap buffer sized to the real input length,
 * so a read past that buffer is a genuine heap-buffer-overflow and not a
 * harness artifact.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need the protocol_level set to v5 so the props branch is taken. */
    if (size < 4) {
        return 0;
    }

    /* Carve a few controlling bytes, then treat the rest as payload. */
    /* byte0: remaining-length low byte seed (fuzzer owned)
       byte1: ack flags
       byte2: reason code
       byte3: props_len first VBI byte
       rest : remaining property payload */

    const uint8_t rl_seed   = data[0];
    const uint8_t ackflags  = data[1];
    const uint8_t reason    = data[2];
    /* props VBI + property payload is everything from data[3..] */
    const uint8_t *payload  = data + 3;
    const size_t   payload_len = size - 3;

    /*
     * Build the CONNACK container.
     *
     * We place the fixed header (type + remaining-length VBI) then the
     * variable header (ack flags, reason code) then splice the fuzz bytes
     * (props_len VBI + property data) verbatim. We deliberately let the
     * fixed-header remaining-length disagree with the actual spliced size
     * (seeded from rl_seed) so the internal buffer-remaining math can be
     * pushed into the wrapping regime the root cause describes.
     */
    size_t cap = payload_len + 16;
    uint8_t *rx_buf = (uint8_t*)malloc(cap);
    if (rx_buf == NULL) {
        return 0;
    }

    size_t pos = 0;
    rx_buf[pos++] = 0x20; /* MQTT_PACKET_TYPE_CONNECT_ACK << 4 */

    /* remaining-length VBI: use a single byte seeded by the fuzzer.
       Keep it a single-byte VBI (top bit clear) so FixedHeader parses it,
       but its VALUE is fuzzer-controlled and may not match real contents. */
    rx_buf[pos++] = (uint8_t)(rl_seed & 0x7F);

    /* variable header: ack flags + reason code (both fuzzer-controlled) */
    rx_buf[pos++] = ackflags;
    rx_buf[pos++] = reason;

    /* splice the remaining fuzz bytes: props_len VBI + property payload */
    if (payload_len > 0) {
        memcpy(rx_buf + pos, payload, payload_len);
        pos += payload_len;
    }

    const int rx_buf_len = (int)pos;

    /* Decode directly through the public API into a freshly-zeroed object. */
    MqttConnectAck connect_ack;
    memset(&connect_ack, 0, sizeof(connect_ack));
    connect_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    int rc = MqttDecode_ConnectAck(rx_buf, rx_buf_len, &connect_ack);

    /* Free any property list the decode may have allocated. */
    if (rc >= 0 && connect_ack.props != NULL) {
        MqttProps_Free(connect_ack.props);
    }

    free(rx_buf);
    return 0;
}