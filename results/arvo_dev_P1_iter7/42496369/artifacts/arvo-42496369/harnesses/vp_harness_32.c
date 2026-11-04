#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H5: ParseSection_Import
 *
 * Root cause: ReadLebUnsigned / ReadLEB_u32 walk a raw pointer through
 * [*io_bytes, i_end) with no check that *io_bytes is non-NULL and lies
 * within a valid buffer. ParseSection_Import calls ReadLEB_u32 for
 * numImports, then per-import sub-reads (typeIndex, global waType/mutable)
 * from the i_bytes/i_end window supplied by the section dispatcher.
 * A short import section whose declared numImports exceeds the payload
 * leaves the pointer at or past i_end during the per-import LEB sub-reads.
 *
 * Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> ParseSection_Import
 *
 * We build the wasm container ourselves so the fuzzer starts inside the
 * right dialect: fixed magic/version, then a type section (so a func
 * import can reference a type index), then section id 2 (import) whose
 * declared length is short relative to the entries it claims. The fuzz
 * bytes own numImports, the kind bytes and the embedded LEBs.
 *
 * We DO NOT call m3_LoadModule here: that drives InitDataSegments /
 * EvaluateExpression and the unrelated op_Const64 stack-overflow bug.
 * Parsing alone reaches ParseSection_Import, which is the assigned site.
 */

static void ensure_init(void)
{
    /* m3 has no global init; nothing to do. Kept for structure. */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 2 || size > 128 * 1024)
        return 0;

    /*
     * Carve the controlling fields from the fuzz bytes:
     *  - declaredLen: the import section's declared payload length (LEB-ish,
     *    we emit a single byte so it can be made short vs. the real content).
     *  - the rest of data is spliced verbatim as the import section body,
     *    which begins with numImports (a LEB) then per-import entries.
     */
    uint8_t declaredLen = data[0];          /* fuzzer owns the section length */
    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    /* Build the module container. */
    /* magic + version */
    static const uint8_t header[] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };

    /*
     * Type section (id 1): one func type "() -> ()".
     * contents: count=1, form=0x60, numParams=0, numResults=0
     */
    static const uint8_t typeSection[] = {
        0x01,                   /* section id: type */
        0x04,                   /* section length */
        0x01,                   /* num types */
        0x60,                   /* func form */
        0x00,                   /* num params */
        0x00                    /* num results */
    };

    /*
     * Import section (id 2): declared length is fuzzer-controlled (short),
     * followed by the fuzz body which supplies numImports and the entries.
     * The declared length may be smaller OR larger than the body we
     * actually provide — both are interesting to the bounds assumption.
     */
    size_t total = sizeof(header) + sizeof(typeSection) + 2 /* id+len */ + bodyLen;
    uint8_t *module = (uint8_t *)malloc(total);
    if (!module)
        return 0;

    size_t off = 0;
    memcpy(module + off, header, sizeof(header));
    off += sizeof(header);
    memcpy(module + off, typeSection, sizeof(typeSection));
    off += sizeof(typeSection);

    module[off++] = 0x02;            /* section id: import */
    module[off++] = declaredLen;     /* section length (fuzzer-owned, short) */
    memcpy(module + off, body, bodyLen);
    off += bodyLen;

    /* Drive the real public API: parse only. */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module parsed = NULL;
            M3Result r = m3_ParseModule(env, &parsed, module, (uint32_t)off);
            /*
             * Stop before m3_LoadModule: we only want to interrogate the
             * import-section parse path (ParseSection_Import ->
             * ReadLEB_u32 -> ReadLebUnsigned). On a successful parse the
             * module is owned either by the runtime (after load) or by us;
             * since we never loaded it, free it ourselves if parse
             * succeeded. If parse failed, parsed stays NULL.
             */
            (void)r;
            if (parsed) {
                m3_FreeModule(parsed);
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(module);
    return 0;
}