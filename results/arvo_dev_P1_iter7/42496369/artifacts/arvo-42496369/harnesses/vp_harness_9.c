#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* m3_RunStart is a public entry point into the compile region; declare it here
   in case it is not surfaced by wasm3.h in this checkout. It is a project
   function (source/m3_env.c) with external linkage. */
extern M3Result m3_RunStart (IM3Module io_module);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough fuzz bytes to populate the import-section fields. */
    if (size < 4 || size > 256*1024)
        return 0;

    /*
     * Build a wasm module whose IMPORT section (id 2) is deliberately shaped so
     * that ParseSection_Import reads a numImports value and per-import LEBs from
     * a window (i_bytes..i_end) that may be at or past its end. The fuzzer owns
     * numImports, the import-kind bytes, and the embedded LEBs; the declared
     * section length is kept short relative to what numImports asks for, so the
     * inner ReadLEB_u32 / Read_utf8 / Read_u8 calls can walk the pointer to/past
     * i_end -> straight into ReadLebUnsigned's unguarded loop.
     */

    /* Fixed header: magic + version. */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };

    /* A minimal type section (id 1): one type "() -> ()".
       1 01 60 00 00  ->  section id 1, len 4, count 1, func 0x60, 0 params, 0 results */
    static const uint8_t typesec[] = {
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00
    };

    /*
     * Import section (id 2). We take the whole remaining fuzz buffer as the raw
     * payload of the import section, but declare its length as a short, fuzzer-
     * influenced value so the section window handed to ParseSection_Import can be
     * shorter than the data its LEBs/utf8 lengths claim to need. We keep the
     * declared length as a single LEB byte (<=127) to make the window small on
     * purpose, while the payload bytes drive numImports and the per-import reads.
     *
     * Layout of the splice:
     *   data[0] -> declared section length (1 LEB byte, forced to 1..127)
     *   data[1..] -> import-section payload (numImports, utf8 lens, kinds, LEBs)
     */

    uint8_t declLen = (uint8_t)(data[0] & 0x7f);
    if (declLen == 0) declLen = 1;

    const uint8_t *payload = data + 1;
    size_t payloadAvail = size - 1;

    /* The section actually carries 'declLen' bytes (or fewer if we ran out). The
       library's section dispatcher trusts declLen to size i_end; if declLen says
       more than we spliced, the window points past our buffer end — still the
       same unguarded-pointer condition. We give it min(declLen, payloadAvail). */
    size_t sectBytes = declLen;
    if (sectBytes > payloadAvail) sectBytes = payloadAvail;

    size_t total = sizeof(header) + sizeof(typesec)
                 + 1 /* import section id */
                 + 1 /* declLen LEB */
                 + sectBytes;

    uint8_t *mod = (uint8_t *) malloc(total);
    if (!mod)
        return 0;

    size_t off = 0;
    memcpy(mod + off, header, sizeof(header));            off += sizeof(header);
    memcpy(mod + off, typesec, sizeof(typesec));          off += sizeof(typesec);
    mod[off++] = 0x02;                                    /* import section id */
    mod[off++] = declLen;                                 /* declared length */
    memcpy(mod + off, payload, sectBytes);                off += sectBytes;

    /* Standard wasm3 setup (matches the reference harness). */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)total);

            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* NEW ROUTE: drive the parsed module through m3_RunStart,
                       a region entry point no accepted harness calls. It will
                       compile and run any declared start function, exercising
                       CompileFunction via a path distinct from m3_FindFunction. */
                    (void) m3_RunStart(module);

                    /* Also keep the generic lookup path available. */
                    IM3Function f = NULL;
                    (void) m3_FindFunction(&f, runtime, "main");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}