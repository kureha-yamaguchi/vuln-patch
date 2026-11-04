#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H6: ParseSection_Data route into ReadLebUnsigned.
 *
 * We construct a minimal-but-valid WASM module container in the harness and
 * splice the fuzz bytes into the Data section (id 0x0B) body. ParseSection_Data
 * reads numDataSegments as a LEB u32, then for each segment reads memoryRegion
 * (LEB), an init expression (Parse_InitExpr), and a size (LEB), advancing the
 * shared bytes cursor against i_end with the exact unchecked-end assumption of
 * the root cause. By giving the fuzzer full control of the segment count and
 * the segment body bytes (no clamping), we drive this parse-time sibling of the
 * crash site rather than re-finding the InitElements/Compile path.
 *
 * The anchor mapping (bytes -> m3_ParseModule(env,&mod,buf,len)) matches the
 * reference harness, so the recorded PoC remains a usable seed; we just place
 * the fuzz payload where the Data section parser will walk it.
 */

/* Fixed WASM header: magic + version. */
static const uint8_t k_wasm_header[8] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
};

/* A tiny Memory section (id 0x05) so a Data section is contextually plausible:
 * 1 memory, flags=0, min=1. */
static const uint8_t k_memory_section[] = {
    0x05,             /* section id: Memory */
    0x03,             /* section size */
    0x01,             /* count = 1 */
    0x00,             /* limits flag = 0 (min only) */
    0x01              /* min = 1 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    static IM3Environment env = NULL;

    if (!initialized) {
        env = m3_NewEnvironment();
        initialized = 1;
    }
    if (!env) return 0;

    if (size < 2) return 0;
    /* Keep per-input work bounded. */
    if (size > 128 * 1024) size = 128 * 1024;

    /* ---- Route A: build a module whose Data section body is fuzz-controlled.
     *
     * The first byte selects how large (in LEB terms) the data-section-size
     * field claims to be vs. the actual spliced body, so the fuzzer can create
     * inconsistency between the declared section length and the real buffer end.
     */

    /* The fuzz payload becomes the Data section *content* (starting with the
     * LEB numDataSegments the parser reads first). */
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Declared section size: carve from the first byte so the fuzzer can make
     * the section claim to be shorter/longer than the real payload. We emit it
     * as a single LEB byte when it fits, else as the true body length. Either
     * way the parser's i_end is bounded by this declared size, and inconsistent
     * segment counts inside `body` drive ReadLebUnsigned past the real content. */
    uint32_t declared = data[0];
    /* Mix in low bits of body_len so mutations stay meaningful. */
    if (declared == 0) declared = (uint32_t)(body_len & 0x7f);

    /* Build the Data section: id, size (LEB), body. We encode `declared` as a
     * multi-byte LEB u32 to let the fuzzer express sizes beyond one byte. */
    uint8_t sizebuf[5];
    size_t sizelen = 0;
    {
        uint32_t v = declared;
        do {
            uint8_t b = (uint8_t)(v & 0x7f);
            v >>= 7;
            if (v) b |= 0x80;
            sizebuf[sizelen++] = b;
        } while (v && sizelen < 5);
    }

    size_t total = sizeof(k_wasm_header)
                 + sizeof(k_memory_section)
                 + 1              /* data section id */
                 + sizelen        /* data section size LEB */
                 + body_len;      /* data section body (fuzz payload) */

    uint8_t *mod = (uint8_t *)malloc(total);
    if (!mod) return 0;

    size_t off = 0;
    memcpy(mod + off, k_wasm_header, sizeof(k_wasm_header));
    off += sizeof(k_wasm_header);
    memcpy(mod + off, k_memory_section, sizeof(k_memory_section));
    off += sizeof(k_memory_section);
    mod[off++] = 0x0b;                       /* Data section id */
    memcpy(mod + off, sizebuf, sizelen);
    off += sizelen;
    memcpy(mod + off, body, body_len);
    off += body_len;

    {
        IM3Environment lenv = m3_NewEnvironment();
        if (lenv) {
            IM3Module module = NULL;
            /* Parse-time route: ParseSection_Data walks the fuzz-controlled
             * numDataSegments / init-exprs / sizes against the declared i_end. */
            M3Result r = m3_ParseModule(lenv, &module, mod, (uint32_t)off);
            (void)r;
            if (module) {
                m3_FreeModule(module);
            }
            m3_FreeEnvironment(lenv);
        }
    }
    free(mod);

    /* ---- Route B: feed the raw fuzz bytes through the full pipeline too, so
     * mutations of the recorded PoC (which is a complete module) still reach the
     * parse/load/find machinery. This keeps the PoC seed live while Route A
     * opens the new Data-section parse route. */
    {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, data, (uint32_t)size);
            if (module) {
                r = m3_LoadModule(runtime, module);
                if (r == m3Err_none) {
                    IM3Function f = NULL;
                    m3_FindFunction(&f, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
    }

    return 0;
}