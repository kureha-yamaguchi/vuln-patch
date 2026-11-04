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
 * Root cause under test: MqttDecode_Props advances buf and subtracts from
 * prop_len without re-checking that the remaining buffer still holds each
 * property's bytes. When props_len (or a sub-decode) over-consumes, the next
 * MqttDecode_Vbi receives buf_len = (buf_len - (buf - pbuf)) that has wrapped
 * to a huge word32, so Vbi's "buf_len < rc+1" bound never fires and it reads
 * past the heap buffer.
 *
 * This harness opens a NEW ROUTE: MqttDecode_Auth (not called by any accepted
 * harness) is another caller of both MqttDecode_Vbi and MqttDecode_Props that
 * parses a reason code then a properties block exactly like Disconnect.
 *
 * We build the AUTH container (0xF0 + remaining-length VBI) in the harness and
 * splice the fuzz bytes into the reason-code + props_len + property payload so
 * the fuzzer starts inside the v5 AUTH dialect. The controlling fields
 * (remaining length, reason code, props_len VBI, property bytes) come straight
 * from the fuzz input and are NOT clamped.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Heap-allocate the packet buffer so ASan has real redzones around the
     * exact object MqttDecode_Auth walks (mirrors the PoC allocation shape). */

    /*
     * Container layout we emit:
     *   [0]      0xF0  (MQTT_PACKET_TYPE_AUTH << 4)
     *   [1..]    remaining-length VBI (we derive from fuzz bytes, unclamped)
     *   payload: reason code byte, props_len VBI, property bytes
     *
     * To let the fuzzer own the dangerous fields directly while keeping the
     * fixed header valid enough to reach MqttDecode_Props, we encode a
     * single-byte remaining length taken from the fuzz stream, then paste the
     * rest of the fuzz bytes verbatim as the AUTH payload. This gives the
     * fuzzer control of reason_code, props_len and every property byte.
     */

    const uint8_t rl_byte = data[0];           /* fuzzer-owned remaining length */
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Total packet = header(0xF0) + 1 remaining-length byte + payload bytes. */
    size_t pkt_len = 2 + payload_len;

    uint8_t *buf = (uint8_t *)malloc(pkt_len);
    if (buf == NULL) {
        return 0;
    }

    buf[0] = 0xF0;                 /* AUTH type, flags 0 */
    buf[1] = (uint8_t)(rl_byte & 0x7F); /* single-byte VBI remaining length; fuzzer-owned value */
    if (payload_len > 0) {
        memcpy(buf + 2, payload, payload_len);
    }

    /* Primary new route: public packet decode API into MqttDecode_Auth
     * -> MqttDecode_Vbi / MqttDecode_Props. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
    auth.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttDecode_Auth(buf, (int)pkt_len, &auth);

    /* Clean up any property list the decoder allocated (library owns the
     * pointers into our buffer, but the MqttProp nodes are heap). */
    if (rc >= 0 && auth.props != NULL) {
        MqttProps_Free(auth.props);
        auth.props = NULL;
    }

    /* Second route through the same region: feed the identical container to
     * MqttDecode_UnsubscribeAck, another Props/Vbi caller not yet exercised,
     * using a matching fixed-header type so its remaining-length math runs. */
    {
        size_t ulen = pkt_len;
        uint8_t *ubuf = (uint8_t *)malloc(ulen);
        if (ubuf != NULL) {
            memcpy(ubuf, buf, ulen);
            ubuf[0] = 0xB0; /* UNSUBACK type << 4 */

            MqttUnsubscribeAck unsuback;
            memset(&unsuback, 0, sizeof(unsuback));
#ifdef WOLFMQTT_V5
            unsuback.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int urc = MqttDecode_UnsubscribeAck(ubuf, (int)ulen, &unsuback);
#ifdef WOLFMQTT_V5
            if (urc >= 0 && unsuback.props != NULL) {
                MqttProps_Free(unsuback.props);
                unsuback.props = NULL;
            }
#else
            (void)urc;
#endif
            free(ubuf);
        }
    }

    free(buf);
    return 0;
}