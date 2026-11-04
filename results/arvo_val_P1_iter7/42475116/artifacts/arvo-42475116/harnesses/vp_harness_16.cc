#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/*
 * H7: Variant_decodeJson with array body and Dimension.
 *
 * Route: UA_decodeJson(buf, &variant, &UA_TYPES[UA_TYPES_VARIANT]) with
 *   {"Type":<non-bytestring>,"Body":[ ...malformed nested arrays... ],"Dimension":[...]}
 *
 * The decoder calls lookAheadForKey("Type"), lookAheadForKey("Body"),
 * lookAheadForKey("Dimension") on the top-level object. Each runs the
 * searchObjectForKeyRec walk that trusts jsmn token `size` child counts
 * against the remaining tokens -> heap-buffer-overflow READ of the 4-byte
 * `type` field past the allocated token array.
 *
 * We build the JSON container in the harness so the fuzzer starts inside
 * the right dialect, and splice fuzz bytes into Body / Dimension (the
 * fields that drive the unchecked array walk). We deliberately keep "Type"
 * a small scalar integer (NOT 15 / ByteString) so the value-decoding path
 * does not reach UA_unbase64, which is an unrelated base64 defect.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve a Type code from the first byte, but force it to a non-ByteString
     * numeric scalar type so the body value-decode never enters UA_unbase64.
     * Allowed built-in numeric type ids (exclude 15=ByteString, 16=String-ish,
     * 12=String, and anything that decodes via base64/string buffers). We use
     * safe pure-numeric scalar ids: 1(Boolean),2(SByte),3(Byte),4(Int16),
     * 5(UInt16),6(Int32),7(UInt32),8(Int64),9(UInt64),10(Float),11(Double). */
    static const int numericTypes[] = {1,2,3,4,5,6,7,8,9,10,11};
    int typeId = numericTypes[data[0] % (sizeof(numericTypes)/sizeof(numericTypes[0]))];

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Split the payload into two halves: one for Body, one for Dimension.
     * The fuzzer owns these bytes; we do not clamp their content. We only
     * ensure they go into array positions in the JSON so the token walk
     * sees the array branch of searchObjectForKeyRec. */
    size_t half = payloadLen / 2;
    const uint8_t *bodyBytes = payload;
    size_t bodyLen = half;
    const uint8_t *dimBytes = payload + half;
    size_t dimLen = payloadLen - half;

    /* Build: {"Type":<id>,"Body":[<bodyBytes>],"Dimension":[<dimBytes>]} */
    const char *p1 = "{\"Type\":";
    char typeBuf[16];
    int typeLen = snprintf(typeBuf, sizeof(typeBuf), "%d", typeId);
    const char *p2 = ",\"Body\":[";
    const char *p3 = "],\"Dimension\":[";
    const char *p4 = "]}";

    size_t total = strlen(p1) + (size_t)typeLen + strlen(p2) + bodyLen +
                   strlen(p3) + dimLen + strlen(p4);

    char *json = (char*)malloc(total);
    if(!json)
        return 0;

    size_t off = 0;
    memcpy(json + off, p1, strlen(p1)); off += strlen(p1);
    memcpy(json + off, typeBuf, (size_t)typeLen); off += (size_t)typeLen;
    memcpy(json + off, p2, strlen(p2)); off += strlen(p2);
    memcpy(json + off, bodyBytes, bodyLen); off += bodyLen;
    memcpy(json + off, p3, strlen(p3)); off += strlen(p3);
    memcpy(json + off, dimBytes, dimLen); off += dimLen;
    memcpy(json + off, p4, strlen(p4)); off += strlen(p4);

    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = off;

    UA_Variant value;
    UA_Variant_init(&value);

    /* This is the anchored call: it drives the token-trust walk in
     * lookAheadForKey/searchObjectForKeyRec via Variant_decodeJson's
     * "Type"/"Body"/"Dimension" lookaheads. */
    UA_StatusCode retval =
        UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);

    /* Return early after the anchored decode. We do NOT re-encode / re-decode
     * here: that would drive the ByteString/base64 output-size path (and any
     * other value-decoding subsystems) which host an unrelated defect. The
     * region we probe is fully exercised by the decode above. */
    if(retval == UA_STATUSCODE_GOOD)
        UA_Variant_deleteMembers(&value);

    free(json);
    return 0;
}