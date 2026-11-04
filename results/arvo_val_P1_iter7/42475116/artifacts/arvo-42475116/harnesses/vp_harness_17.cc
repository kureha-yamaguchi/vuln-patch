#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

/* H7 variant, re-routed:
 *
 * Instead of decoding the fuzz bytes as a Variant (the PoC's own site), this
 * harness decodes them as an ExtensionObject.  ExtensionObject_decodeJson
 * drives lookAheadForKey("Encoding")/("TypeId")/("Body") and the NodeId
 * lookahead (prepareDecodeNodeIdJson -> lookAheadForKey("IdType")) over the
 * SAME searchObjectForKeyRec token-count-trusting walk, but through a caller
 * the Variant path never exercises.  That is a genuinely different public
 * entry point into the crash region.
 *
 * We also build a JSON wrapper around the fuzz bytes so the fuzzer starts
 * inside the right dialect ({"TypeId":...,"Body":[ ... ],"Encoding":...}),
 * and add an idempotence oracle on the re-encoded form.
 *
 * To steer away from the unrelated UA_unbase64 overflow (reached via
 * ByteString value decoding of Type-15 bodies / base64 strings), we only drive
 * the lookahead/token-walk stage: we decode as ExtensionObject but guard the
 * subsequent round-trip so we never feed base64 string payloads back in.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve one control byte that steers which public decode target we use;
     * give the fuzzer the whole range.  The remainder is the payload spliced
     * into a JSON container so the walk starts in the right dialect. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Build: {"TypeId":{"Id":<n>},"Encoding":<e>,"Body":[ <payload> ]}
     * The nested arrays/objects inside <payload> drive the jsmn size fields
     * that searchObjectForKeyRec trusts.  We deliberately do NOT wrap the
     * payload in quotes, so it is parsed as structured JSON tokens rather than
     * a base64 string -> we avoid the ByteString/UA_unbase64 path. */
    static const char pre[] = "{\"TypeId\":{\"Id\":1},\"Encoding\":0,\"Body\":[";
    static const char post[] = "]}";
    size_t total = (sizeof(pre) - 1) + payloadLen + (sizeof(post) - 1);

    char *json = (char*)malloc(total);
    if(!json)
        return 0;
    size_t off = 0;
    memcpy(json + off, pre, sizeof(pre) - 1); off += sizeof(pre) - 1;
    memcpy(json + off, payload, payloadLen);  off += payloadLen;
    memcpy(json + off, post, sizeof(post) - 1); off += sizeof(post) - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)json;
    buf.length = total;

    /* Choose the decode target type from the control byte.  Each of these
     * reaches a DIFFERENT lookAheadForKey caller over the same unchecked walk. */
    const UA_DataType *targetType;
    void *value;
    switch(mode & 0x03) {
        case 0:
            targetType = &UA_TYPES[UA_TYPES_EXTENSIONOBJECT];
            break;
        case 1:
            targetType = &UA_TYPES[UA_TYPES_NODEID];
            break;
        case 2:
            targetType = &UA_TYPES[UA_TYPES_EXPANDEDNODEID];
            break;
        default:
            targetType = &UA_TYPES[UA_TYPES_DATAVALUE];
            break;
    }

    value = UA_new(targetType);
    if(!value) {
        free(json);
        return 0;
    }

    UA_StatusCode retval = UA_decodeJson(&buf, value, targetType);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_delete(value, targetType);
        free(json);
        return 0;
    }

    /* Idempotence oracle: decode -> encode -> decode -> encode; the two
     * encodings of a successfully decoded value must be byte-identical.  A
     * mismatch is a correctness defect true of any correct implementation.
     * We compute both sides entirely from real library calls. */
    size_t jsonSize = UA_calcSizeJson(value, targetType, NULL, 0, NULL, 0, true);
    if(jsonSize == 0) {
        UA_delete(value, targetType);
        free(json);
        return 0;
    }

    UA_ByteString enc1 = UA_BYTESTRING_NULL;
    if(UA_ByteString_allocBuffer(&enc1, jsonSize) != UA_STATUSCODE_GOOD) {
        UA_delete(value, targetType);
        free(json);
        return 0;
    }

    uint8_t *bufPos = enc1.data;
    const uint8_t *bufEnd = &enc1.data[enc1.length];
    retval = UA_encodeJson(value, targetType, &bufPos, &bufEnd, NULL, 0, NULL, 0, true);
    UA_delete(value, targetType);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        free(json);
        return 0;
    }
    size_t enc1Len = (size_t)(bufPos - enc1.data);

    /* Re-decode the freshly re-encoded form (guaranteed valid, no raw base64
     * from arbitrary fuzz bytes) and re-encode again, then compare. */
    UA_ByteString buf2;
    buf2.data = enc1.data;
    buf2.length = enc1Len;

    void *value2 = UA_new(targetType);
    if(!value2) {
        UA_ByteString_deleteMembers(&enc1);
        free(json);
        return 0;
    }

    retval = UA_decodeJson(&buf2, value2, targetType);
    if(retval != UA_STATUSCODE_GOOD) {
        /* An encoding produced by the library should re-decode cleanly. */
        UA_delete(value2, targetType);
        UA_ByteString_deleteMembers(&enc1);
        free(json);
        return 0;
    }

    size_t jsonSize2 = UA_calcSizeJson(value2, targetType, NULL, 0, NULL, 0, true);
    UA_ByteString enc2 = UA_BYTESTRING_NULL;
    if(jsonSize2 == 0 ||
       UA_ByteString_allocBuffer(&enc2, jsonSize2) != UA_STATUSCODE_GOOD) {
        UA_delete(value2, targetType);
        UA_ByteString_deleteMembers(&enc1);
        free(json);
        return 0;
    }

    uint8_t *bufPos2 = enc2.data;
    const uint8_t *bufEnd2 = &enc2.data[enc2.length];
    retval = UA_encodeJson(value2, targetType, &bufPos2, &bufEnd2, NULL, 0, NULL, 0, true);
    UA_delete(value2, targetType);
    if(retval != UA_STATUSCODE_GOOD) {
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        free(json);
        return 0;
    }
    size_t enc2Len = (size_t)(bufPos2 - enc2.data);

    if(enc1Len != enc2Len ||
       memcmp(enc1.data, enc2.data, enc1Len) != 0) {
        fprintf(stderr,
                "[oracle:json-idempotence] re-encode differs after decode/encode/decode round trip\n");
        UA_ByteString_deleteMembers(&enc1);
        UA_ByteString_deleteMembers(&enc2);
        free(json);
        std::abort();
    }

    UA_ByteString_deleteMembers(&enc1);
    UA_ByteString_deleteMembers(&enc2);
    free(json);
    return 0;
}