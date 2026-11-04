#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H2: ParseSection_Type
 *
 * Root cause: ReadLEB_u32 -> ReadLebUnsigned advances/dereferences the section
 * byte pointer guarded only by `ptr < i_end`. ParseSection_Type reads
 * numTypes, then per-type form / numArgs / numRets / arg types / ret types with
 * ReadLEB_u32 / ReadLEB_i7 over the Type section span. If numTypes / numArgs /
 * numRets are declared large relative to the actual bytes, those LEB readers
 * walk the span to i_end (and beyond if the span/end was mis-computed by the
 * section walker) — the same unvalidated-span assumption in a different parser.
 *
 * Route: build a minimal wasm container (magic + version) and a Type section
 * (id 0x01) whose declared size and numTypes/form/numArgs/numRets are carved
 * from the fuzz bytes, then drive the entire module through m3_ParseModule.
 * This reaches ParseSection_Type directly from the public parse entry — a
 * different route than the PoC's m3_FindFunction/compile path.
 *
 * NEW ROUTE: this harness drives the input through m3_ParseModule focusing on
 * the Type-section span, and additionally performs m3_LoadModule only when
 * parse succeeds so the fixed build continues to explore. The anchored concern
 * (unvalidated LEB span in ParseSection_Type) is reached before any compile.
 */

/* Append one byte */
static void put8(uint8_t **p, uint8_t *end, uint8_t v) {
    if (*p < end) { **p = v; (*p)++; }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a few control bytes plus a payload */
    if (size < 8) return 0;
    if (size > 256*1024) return 0;

    /*
     * Carve controlling fields from the first bytes. These feed the Type
     * section's LEB-encoded numTypes/form/numArgs/numRets so the fuzzer can
     * freely declare large counts over a short section payload (do not clamp).
     */
    uint8_t declaredSize = data[0];   /* LEB-encoded section size (single byte) */
    uint8_t numTypes     = data[1];   /* numTypes LEB (single byte, high bit controls continuation) */
    uint8_t formByte     = data[2];   /* type form byte */
    uint8_t numArgs      = data[3];   /* numArgs LEB */
    uint8_t numRets      = data[4];   /* numRets LEB */

    const uint8_t *payload = data + 5;
    size_t payloadLen = size - 5;

    /*
     * Build the module container:
     *   magic (4) + version (4)
     *   Type section: id 0x01, size, [numTypes, form, numArgs, ... numRets, ...]
     * We splice the fuzz payload into the body of the type section so truncation
     * and mis-sized spans are explored.
     */
    size_t cap = 8 + 2 /* id+size */ + 4 /* type control bytes */ + payloadLen + 16;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return 0;

    uint8_t *p = buf;
    uint8_t *end = buf + cap;

    /* magic */
    put8(&p, end, 0x00); put8(&p, end, 0x61); put8(&p, end, 0x73); put8(&p, end, 0x6d);
    /* version */
    put8(&p, end, 0x01); put8(&p, end, 0x00); put8(&p, end, 0x00); put8(&p, end, 0x00);

    /* Type section id */
    put8(&p, end, 0x01);
    /* Section size: fuzzer-controlled, intentionally may disagree with content */
    put8(&p, end, declaredSize);

    /* Section body control fields (fuzzer-controlled, unclamped) */
    put8(&p, end, numTypes);
    put8(&p, end, formByte);
    put8(&p, end, numArgs);
    put8(&p, end, numRets);

    /* Remaining fuzz bytes as the raw rest of the type-section body */
    for (size_t i = 0; i < payloadLen && p < end; ++i)
        put8(&p, end, payload[i]);

    size_t modLen = (size_t)(p - buf);

    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            /* Primary route into ParseSection_Type via the public parse API */
            M3Result result = m3_ParseModule(env, &module, buf, modLen);
            if (module) {
                /* If parse succeeded, keep exploring deeper on the fixed build. */
                if (result == m3Err_none) {
                    M3Result lr = m3_LoadModule(runtime, module);
                    if (lr != m3Err_none) {
                        m3_FreeModule(module);
                    }
                    /* module now owned by runtime on success; don't free */
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(buf);
    return 0;
}