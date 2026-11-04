#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// Route H4: drive fuzz bytes directly into MqttDecode_Publish (public API, not
// yet exercised) -> MqttDecode_Props/MqttDecode_Vbi.
//
// We build a MQTT v5 PUBLISH container in the harness:
//   byte0: 0x30 | qos-flags  (PUBLISH)
//   remaining-length VBI
//   2-byte topic length + topic bytes
//   optional 2-byte packet id (QoS > 0)
//   props_len VBI
//   property bytes
// The fuzzer owns topic length, props_len and the property payload so the
// buffer-remaining math handed to Vbi can wrap to a huge word32.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Carve a flags nibble for the fixed header from the first byte so we can
    // select QoS (which controls whether a packet id is parsed in Publish).
    uint8_t flags = data[0] & 0x0F;
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    // Build the PUBLISH packet buffer directly into an rx_buf. We splice the
    // fuzz bytes straight in as the full packet body after the fixed header.
    //
    // Layout we emit:
    //   [0]       0x30 | flags
    //   [1..]     remaining-length VBI (we encode the actual body length)
    //   [body]    verbatim fuzz bytes (topic len, topic, pkt id, props...)
    //
    // The body (topic length prefix, props_len VBI, property data) is entirely
    // fuzzer-controlled, so inconsistent lengths push the internal
    // buffer-remaining computation negative -> wraps to huge word32 in Vbi.

    // Reserve a generous but bounded buffer.
    const size_t MAX_BODY = 4096;
    size_t body_len = rem;
    if (body_len > MAX_BODY) {
        body_len = MAX_BODY;
    }

    // Encode remaining-length VBI for body_len.
    uint8_t vbi[5];
    int vbi_len = 0;
    {
        uint32_t x = (uint32_t)body_len;
        do {
            uint8_t enc = x & 0x7F;
            x >>= 7;
            if (x > 0) {
                enc |= 0x80;
            }
            vbi[vbi_len++] = enc;
        } while (x > 0 && vbi_len < 5);
    }

    size_t pkt_len = 1 + (size_t)vbi_len + body_len;
    uint8_t *rx_buf = (uint8_t*)malloc(pkt_len ? pkt_len : 1);
    if (rx_buf == nullptr) {
        return 0;
    }

    size_t off = 0;
    rx_buf[off++] = (uint8_t)(0x30 | flags); // PUBLISH type with fuzzed flags
    for (int i = 0; i < vbi_len; i++) {
        rx_buf[off++] = vbi[i];
    }
    memcpy(rx_buf + off, p, body_len);
    off += body_len;

    // Set the protocol level to v5 so property parsing runs.
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
    publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttDecode_Publish(rx_buf, (int)pkt_len, &publish);

#ifdef WOLFMQTT_V5
    if (rc >= 0 && publish.props != nullptr) {
        MqttProps_Free(publish.props);
        publish.props = nullptr;
    }
#else
    (void)rc;
#endif

    free(rx_buf);
    return 0;
}