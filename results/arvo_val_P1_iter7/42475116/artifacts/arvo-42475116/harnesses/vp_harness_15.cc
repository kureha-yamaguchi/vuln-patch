/* H7: Variant_decodeJson with array body and Dimension.
 * Drive UA_decodeJson into the Variant lookahead path via the array-valued
 * Variant route, exercising searchObjectForKeyRec over "Type"/"Body"/
 * "Dimension" with malformed nested arrays. We build the Variant JSON
 * container in the harness and splice the fuzz bytes into the Body/Dimension
 * fields that drive the token-count-trust walk. */

#include <open62541/types.h>
#include <open62541/types_generated_handling.h>
#include "ua_types_encoding_json.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Build a JSON document around the fuzz payload that forces the
 * Variant_decodeJson array-body path (Type integer + "Body" array +
 * "Dimension" array). The fuzz bytes become the Body/Dimension element
 * content, so the jsmn tokenizer produces the malformed nested-array
 * structure that desynchronizes searchObjectForKeyRec's declared sizes
 * from the remaining token count. */
extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 1)
        return 0;

    /* Carve the Variant type id from the first byte. Give the fuzzer the
     * whole range (not clamped to a safe scalar type) so it can select
     * the array/ExtensionObject-ish codepaths too. */
    unsigned typeId = (unsigned)(data[0] % 25u) + 1u; /* 1..25 */
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    /* Assemble: {"Type":<id>,"Body":[<payload>],"Dimension":[<payload>]}
     * The payload is spliced raw into the Body and Dimension arrays, so
     * libFuzzer mutations shape the nested object/array token structure
     * that drives the unchecked recursive key search. */
    char prefix[64];
    int pre = snprintf(prefix, sizeof(prefix),
                       "{\"Type\":%u,\"Body\":[", typeId);
    if(pre < 0)
        return 0;

    static const char mid[] = "],\"Dimension\":[";
    static const char suffix[] = "]}";

    size_t total = (size_t)pre + payloadLen + (sizeof(mid) - 1) +
                   payloadLen + (sizeof(suffix) - 1);

    char *doc = (char*)malloc(total);
    if(!doc)
        return 0;

    size_t off = 0;
    memcpy(doc + off, prefix, (size_t)pre);           off += (size_t)pre;
    memcpy(doc + off, payload, payloadLen);           off += payloadLen;
    memcpy(doc + off, mid, sizeof(mid) - 1);          off += sizeof(mid) - 1;
    memcpy(doc + off, payload, payloadLen);           off += payloadLen;
    memcpy(doc + off, suffix, sizeof(suffix) - 1);    off += sizeof(suffix) - 1;

    UA_ByteString buf;
    buf.data = (UA_Byte*)doc;
    buf.length = off;

    UA_Variant value;
    UA_Variant_init(&value);

    /* This drives Variant_decodeJson -> lookAheadForKey("Type") ->
     * searchObjectForKeyRec over the object containing the malformed
     * Body/Dimension arrays: the region under analysis. We deliberately
     * stop here (no encode/re-decode round trip) to avoid driving the
     * unrelated base64 output-size path via ByteString_decodeJson. */
    UA_StatusCode retval =
        UA_decodeJson(&buf, &value, &UA_TYPES[UA_TYPES_VARIANT]);

    UA_Variant_deleteMembers(&value);
    free(doc);

    (void)retval;
    return 0;
}