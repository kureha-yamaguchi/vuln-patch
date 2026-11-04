#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H5: MqttDecode_Auth — MQTT v5 AUTH packet with properties.
 *
 * Route: MqttDecode_Auth parses a reason code then a properties block
 * identically to MqttDecode_Disconnect (the PoC's site). It calls
 * MqttDecode_Vbi and MqttDecode_Props with the same buffer-remaining
 * computation and no re-validation that props_len fits before handing a
 * (possibly wrapped) length to Vbi.
 *
 * We build the AUTH container (0xF0, remaining-length VBI) in the harness
 * and splice the fuzz bytes into the reason-code + props_len + property
 * bytes region, so the fuzzer starts inside the v5 AUTH dialect and owns
 * the controlling fields (remaining length, reason code, props_len VBI,
 * property identifier/data). MqttDecode_Auth is the public decode entry
 * point for AUTH packets and is not exercised by any other harness.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* The fuzzer owns the AUTH packet body (everything after the fixed
     * header). We reserve a copy so the library parses a heap buffer sized
     * exactly to the payload, making any over-read visible to ASan. */

    /* Build the AUTH packet in a heap buffer so out-of-bounds reads are
     * caught precisely at the end of the allocation. */

    /* Fixed header: byte 0 = type/flags (AUTH), then remaining-length VBI.
     * We let the remaining-length come from the first fuzz byte so the
     * fuzzer controls whether it exceeds the actual payload (the root
     * cause: prop_len / remaining advancing buf past the real end). */

    const uint8_t remain_byte = data[0];        /* controls remaining len */
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Total packet = 1 (type) + 1 (remaining-length VBI, single byte here)
     * + body_len. Keep remaining-length a single VBI byte (<128) by masking
     * so we stay in the simple-header case but still let the *value* exceed
     * the real body (root-cause: remaining > available bytes). */
    uint8_t rl = (uint8_t)(remain_byte & 0x7F);

    size_t pkt_len = 2 + body_len;
    uint8_t *pkt = (uint8_t *)malloc(pkt_len);
    if (pkt == NULL) {
        return 0;
    }

    pkt[0] = MQTT_PACKET_TYPE_AUTH << 4; /* 0xF0 */
    pkt[1] = rl;                         /* remaining length VBI (1 byte) */
    if (body_len > 0) {
        memcpy(pkt + 2, body, body_len);
    }

    /* MqttDecode_Auth parses: fixed header -> reason code -> props_len VBI
     * -> MqttDecode_Props. The reason code and props_len come from the body
     * (i.e. fuzz bytes), so the fuzzer controls the exact fields that drive
     * the wrapped-buf_len into MqttDecode_Vbi. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));

    int rc = MqttDecode_Auth(pkt, (int)pkt_len, &auth);

    if (rc >= 0 && auth.props != NULL) {
        MqttProps_Free(auth.props);
    }

    free(pkt);
    return 0;
}