#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H1: InitElements via m3_LoadModule.
 *
 * Route A (anchor): feed (data,size) to m3_ParseModule EXACTLY like the
 * reference harness, then m3_LoadModule + m3_FindFunction. This preserves the
 * recorded PoC's byte-to-API mapping so the seed still triggers.
 *
 * Route B (exploration): build a NEW container in-harness with a valid header,
 * a Type section, a Function section and an Element section (id 9) whose segment
 * count and body bytes are carved from the fuzz input. Feed that to a second
 * ParseModule/LoadModule so the fuzzer drives InitElements' numElementSegments /
 * elementSection span with its own bytes, independent of the PoC's compile path.
 */

static void run_once(IM3Environment env, const uint8_t *buf, size_t len)
{
    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, len);
    if (module) {
        result = m3_LoadModule (runtime, module);   /* InitElements runs here */
        if (result == 0) {
            IM3Function f = NULL;
            m3_FindFunction (&f, runtime, "fib");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    /* ---- Route A: anchor on the recorded PoC mapping, verbatim ---- */
    run_once (env, data, size);

    /* ---- Route B: synthesize an Element-section module from fuzz bytes ---- */
    /*
     * Container layout:
     *   magic+version (8)
     *   Type section    (id 1): one type ()->()
     *   Function section(id 3): one function of type 0
     *   Element section (id 9): count + body spliced from fuzz bytes
     *   Code section    (id 10): one empty-ish body (so load can complete and
     *                            InitElements has numFunctions>0 to index)
     *
     * The element section's count byte and its trailing bytes come straight
     * from the fuzzer: numElementSegments and the per-segment index/offset/
     * numElements LEBs are what InitElements reads via ReadLEB_u32 over the
     * elementSection..elementSectionEnd span. We do NOT clamp them.
     */
    {
        static const uint8_t prefix[] = {
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, /* \0asm v1 */
            /* Type section: id=1, len=4, count=1, form=0x60, nargs=0, nrets=0 */
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            /* Function section: id=3, len=2, count=1, typeidx=0 */
            0x03, 0x02, 0x01, 0x00,
        };

        /* Carve element-section bytes from the fuzz input.               */
        /* First fuzz byte = declared segment count LEB (fuzzer-owned).   */
        /* Remaining fuzz bytes = segment body (index/offset/numElements).*/
        size_t avail = size;
        const uint8_t *fz = data;

        /* element section body = (count byte) + (rest of fuzz input)     */
        /* Cap the spliced body so the whole module stays modest.         */
        size_t ebody = avail;
        if (ebody > 4096) ebody = 4096;

        /* Code section: one function body with code size 2, one 'end'.   */
        /* body: locals-count=0, end(0x0b)  -> size 2                     */
        static const uint8_t codesec[] = {
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
        };

        /* element section header: id=9, len, then body.                  */
        /* len must cover ebody; encode as single-byte LEB if it fits.    */
        if (ebody <= 0x7f) {
            size_t total = sizeof(prefix) + 2 /*id+len*/ + ebody + sizeof(codesec);
            uint8_t *mod = (uint8_t *) __builtin_alloca (total);
            size_t p = 0;

            for (size_t i = 0; i < sizeof(prefix); ++i) mod[p++] = prefix[i];

            mod[p++] = 0x09;                 /* element section id */
            mod[p++] = (uint8_t) ebody;      /* section length LEB */
            for (size_t i = 0; i < ebody; ++i) mod[p++] = fz[i];

            for (size_t i = 0; i < sizeof(codesec); ++i) mod[p++] = codesec[i];

            run_once (env, mod, total);
        }
    }

    m3_FreeEnvironment (env);
    return 0;
}