#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root cause under analysis:
 *   MqttDecode_Vbi reads *(buf++) guarded only by `buf_len < rc+1`, and its
 *   callers (MqttDecode_Props etc.) pass a buf_len derived from
 *   `prop_len` / `rx_buf_len - (buf - pbuf)`. When the declared property
 *   length disagrees with the actual remaining buffer, Vbi walks off the end.
 *
 * NEW ROUTE (distinct from the accepted set which drives MqttClient_WaitMessage
 * and MqttDecode_Disconnect): call MqttDecode_Props *directly* against a short,
 * precisely-bounded buffer so the Vbi identifier decode and the per-type
 * sub-decoders (MqttDecode_Num / Int / String / nested Vbi) run right at the
 * buffer edge; then exercise the uncovered encode-side (MqttEncode_Props,
 * MqttEncode_Num, MqttEncode_Vbi) and free with MqttProps_Free.
 *
 * Extra project functions exercised that the accepted set does not call:
 *   - MqttDecode_Num, MqttDecode_Int, MqttDecode_String (depth-1 helpers)
 *   - MqttProps_Add (via Props), MqttEncode_Props / MqttEncode_Num
 *   - MqttProps_Free on a decoded list
 *
 * Oracle: after a successful decode, the number of bytes consumed must never
 * exceed the buffer we handed in — any correct VBI/property decoder must stay
 * within its declared bounds.
 */

#ifndef WOLFMQTT_V5
/* If V5 isn't compiled in, the property machinery doesn't exist; no-op. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    return 0;
}
#else

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Carve a small control header from the first 2 bytes, then treat the
     * remainder as the raw property payload exactly as the wire format would. */
    uint8_t selector = data[0];
    uint8_t declared = data[1];

    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    if (payload_len == 0) {
        return 0;
    }

    /* Copy payload into a heap buffer so ASAN has an exact boundary right at
     * the end of the declared property region — mirroring how the real crash
     * allocation sized client->rx_buf. */
    byte *buf = (byte*)malloc(payload_len);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, payload, payload_len);

    /* prop_len is the attacker-controlled "Length of Properties" VBI value.
     * We deliberately let it exceed, equal, or fall short of the real buffer
     * so MqttDecode_Vbi/MqttDecode_Props run against mismatched bounds. */
    word32 prop_len;
    if (selector & 0x1) {
        /* Over-claim: declared length larger than buffer -> the classic sibling
         * of the Disconnect crash, now reached directly through Props. */
        prop_len = (word32)payload_len + (word32)declared + 1u;
    } else {
        /* Under/exact claim, bounded to what we actually hold. */
        prop_len = (word32)(declared % (payload_len + 1));
        if (prop_len == 0) {
            prop_len = (word32)payload_len; /* exercise the full span */
        }
    }

    MqttProp *props = NULL;

    /* buf_len passed to Props is the true remaining-buffer size. Props will
     * internally compute (buf_len - (buf - pbuf)) and feed it to Vbi — the
     * exact arithmetic implicated in the crash. */
    int rc = MqttDecode_Props(MQTT_PACKET_TYPE_DISCONNECT, &props, buf,
                              (word32)payload_len, prop_len);

    if (rc >= 0) {
        /* Oracle: a correct decoder must never report consuming more bytes
         * than the buffer it was given. */
        if ((word32)rc > (word32)payload_len) {
            fprintf(stderr,
                "[oracle:props-overread] MqttDecode_Props consumed %d of %zu bytes\n",
                rc, payload_len);
            std::abort();
        }

        /* Re-encode the decoded property list into a generously sized scratch
         * buffer, exercising the uncovered encode path (MqttEncode_Props ->
         * MqttEncode_Num / MqttEncode_Vbi). Round-trip sanity: the re-encoded
         * length should also stay within a plausible bound. */
        if (props != NULL) {
            size_t enc_cap = payload_len + 1024;
            byte *enc = (byte*)malloc(enc_cap);
            if (enc != NULL) {
                memset(enc, 0, enc_cap);
                int enc_len = MqttEncode_Props(MQTT_PACKET_TYPE_DISCONNECT,
                                               props, enc);
                if (enc_len > 0 && (size_t)enc_len > enc_cap) {
                    fprintf(stderr,
                        "[oracle:props-encode-overflow] MqttEncode_Props wrote %d > cap %zu\n",
                        enc_len, enc_cap);
                    std::abort();
                }
                free(enc);
            }
        }
    }

    /* Free whatever MqttProps_Add allocated during the decode. */
    if (props != NULL) {
        MqttProps_Free(props);
    }

    /* Also drive the depth-1 primitive decoders directly against the same
     * raw bytes so Num/Int/String get coverage at the buffer edge. These are
     * total over the first few bytes and feed the same family of
     * length-vs-buffer assumptions. */
    if (payload_len >= 2) {
        word16 n16 = 0;
        (void)MqttDecode_Num(buf, &n16);
    }
    if (payload_len >= 4) {
        word32 n32 = 0;
        (void)MqttDecode_Int(buf, &n32);
    }
    {
        const char *str = NULL;
        word16 strlen16 = 0;
        /* MqttDecode_String reads a 2-byte length then that many bytes; with a
         * short buffer this is the same bounds assumption as Vbi. */
        (void)MqttDecode_String(buf, &str, &strlen16);
    }

    /* Finally, a standalone VBI decode against the exact buffer to keep the
     * anchored crash site directly reachable from the fuzzer's mutations of
     * the recorded PoC. */
    {
        word32 vbi_val = 0;
        (void)MqttDecode_Vbi(buf, &vbi_val, (word32)payload_len);
    }

    free(buf);
    return 0;
}

#endif /* WOLFMQTT_V5 */