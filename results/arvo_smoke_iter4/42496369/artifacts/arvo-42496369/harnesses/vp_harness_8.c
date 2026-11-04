#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H7: m3_FindFunction route-in.
 *
 * Root cause: ReadLebUnsigned advances the input pointer under a ptr < i_end
 * test, but callers reach it (via the compile path / InitElements / the FC
 * extended opcode) with (bytes,end) pairs taken from sections that were not
 * fully bounds-validated at parse time.
 *
 * This harness differs from the reference harness in two ways that open a new
 * route into the region:
 *
 *   1. It builds a module that carries a START section (id 8), so a successful
 *      m3_FindFunction triggers m3_RunStart -> CompileFunction re-entry, and it
 *      ALSO calls m3_RunStart directly before/after as a distinct entry path.
 *
 *   2. It drives m3_FindFunction with a *fuzzer-chosen* function name (not the
 *      fixed "fib"), so the lookup / compile path is exercised over different
 *      functions, and repeats the lookup to probe re-entrant compile.
 *
 * The container magic/version/typical section framing is emitted here so the
 * fuzzer starts "inside the dialect"; the fuzz bytes are spliced in as the
 * whole module body (anchor) AND separately used to choose the lookup name and
 * drive a start section variant.
 */

static IM3Environment g_env = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    if (!g_env) {
        g_env = m3_NewEnvironment();
        if (!g_env)
            return 0;
    }

    /* Carve a selector byte to choose how we drive the module, and a name byte. */
    uint8_t mode = data[0];
    uint8_t name_sel = data[1];

    /* ---------------------------------------------------------------
     * Route A (anchor): parse the fuzz bytes as a module verbatim.
     * This keeps the recorded PoC valid as a seed: (data,size) ->
     * m3_ParseModule exactly like the reference harness.
     * We then diverge: drive the compile path via m3_FindFunction with
     * a fuzzer-chosen name, and additionally call m3_RunStart directly.
     * --------------------------------------------------------------- */
    {
        IM3Runtime runtime = m3_NewRuntime(g_env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(g_env, &module, data, size);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* Choose a lookup name from the fuzz bytes so the compile
                     * path is driven over different functions, not just "fib". */
                    char namebuf[16];
                    static const char *const names[] = {
                        "fib", "main", "start", "_start", "run", "f",
                        "test", "export"
                    };
                    const char *lookup;
                    if (name_sel & 0x80) {
                        /* build a short name from fuzz bytes */
                        size_t n = (name_sel & 0x07) + 1;
                        size_t avail = size > 2 ? size - 2 : 0;
                        if (n > avail) n = avail;
                        if (n > sizeof(namebuf) - 1) n = sizeof(namebuf) - 1;
                        for (size_t i = 0; i < n; ++i) {
                            uint8_t c = data[2 + i];
                            /* keep it a plausible identifier byte */
                            namebuf[i] = (c >= 0x20 && c < 0x7f) ? (char)c : 'a';
                        }
                        namebuf[n] = '\0';
                        lookup = namebuf;
                    } else {
                        lookup = names[name_sel % (sizeof(names) / sizeof(names[0]))];
                    }

                    IM3Function f = NULL;
                    result = m3_FindFunction(&f, runtime, lookup);

                    /* Distinct entry path: drive m3_RunStart directly. This
                     * re-enters CompileFunction for a start function without
                     * going through the find-by-name lookup, exercising the
                     * same LEB/opcode region via a different public call. */
                    (void)m3_RunStart;
                    m3_RunStart(runtime->modules ? module : module);

                    /* Re-entrant probe: look up a second, different name to
                     * drive compile again on the already-loaded module. */
                    if (mode & 0x01) {
                        IM3Function f2 = NULL;
                        (void)m3_FindFunction(&f2, runtime,
                            names[(name_sel + 1) % (sizeof(names) / sizeof(names[0]))]);
                    }
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
    }

    /* ---------------------------------------------------------------
     * Route B: build a module container with an explicit START section
     * (id 8) in the harness, splicing fuzz bytes into the code body so
     * the fuzzer starts inside the "has start function" dialect. The
     * start function index and the body bytes are owned by the fuzzer.
     *
     * Layout:
     *   magic/version
     *   type    section (id 1): one type () -> ()
     *   function section (id 3): one function of type 0
     *   start   section (id 8): start = function 0
     *   code    section (id 10): one body carved from fuzz bytes
     * --------------------------------------------------------------- */
    {
        /* body bytes come from the tail of the fuzz input */
        size_t body_off = 2;
        size_t body_len = (size > body_off) ? (size - body_off) : 0;
        if (body_len > 1024) body_len = 1024; /* keep per-input work small */

        /* fuzzer owns the start function index (truncated to the single
         * declared function via encoding, but we let the raw byte vary so
         * the parse-phase bounds handling is exercised). */
        uint8_t start_idx = (size > 0) ? data[size - 1] : 0;

        unsigned char buf[2048];
        size_t p = 0;

        /* magic + version */
        buf[p++] = 0x00; buf[p++] = 0x61; buf[p++] = 0x73; buf[p++] = 0x6d;
        buf[p++] = 0x01; buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00;

        /* type section: id 1, one type () -> () */
        buf[p++] = 0x01;              /* section id */
        buf[p++] = 0x04;              /* section size */
        buf[p++] = 0x01;              /* count */
        buf[p++] = 0x60;              /* func type */
        buf[p++] = 0x00;              /* num params */
        buf[p++] = 0x00;              /* num results */

        /* function section: id 3, one function of type 0 */
        buf[p++] = 0x03;              /* section id */
        buf[p++] = 0x02;              /* section size */
        buf[p++] = 0x01;              /* count */
        buf[p++] = 0x00;              /* type index 0 */

        /* start section: id 8, start = function index (fuzzer-owned byte) */
        buf[p++] = 0x08;              /* section id */
        buf[p++] = 0x01;              /* section size */
        buf[p++] = (unsigned char)(start_idx & 0x7f); /* LEB func index */

        /* code section: id 10 */
        /* code section payload = count(1) + body_size_leb + body */
        /* body = locals_count(0) + fuzz body bytes */
        {
            size_t body_total = 1 /*locals*/ + body_len;
            /* keep sizes small enough for single-byte LEB */
            if (body_total > 0x7f) {
                body_total = 0x7f;
                if (body_len > body_total - 1) body_len = body_total - 1;
            }
            size_t code_payload = 1 /*count*/ + 1 /*body_size leb*/ + body_total;
            if (code_payload > 0x7f) code_payload = 0x7f;

            buf[p++] = 0x0a;                          /* section id 10 */
            buf[p++] = (unsigned char)code_payload;   /* section size */
            buf[p++] = 0x01;                          /* func count */
            buf[p++] = (unsigned char)body_total;     /* body size */
            buf[p++] = 0x00;                          /* local decl count = 0 */
            for (size_t i = 0; i < body_len && p < sizeof(buf); ++i)
                buf[p++] = data[body_off + i];
        }

        if (p <= sizeof(buf)) {
            IM3Runtime runtime = m3_NewRuntime(g_env, 128, NULL);
            if (runtime) {
                IM3Module module = NULL;
                M3Result result = m3_ParseModule(g_env, &module, buf, p);
                if (module) {
                    result = m3_LoadModule(runtime, module);
                    if (result == m3Err_none) {
                        /* m3_RunStart drives CompileFunction on the start
                         * function whose body we carved from fuzz bytes. */
                        (void)m3_RunStart(module);

                        /* Also exercise the find path for completeness. */
                        IM3Function f = NULL;
                        (void)m3_FindFunction(&f, runtime, "fib");
                    } else {
                        m3_FreeModule(module);
                    }
                }
                m3_FreeRuntime(runtime);
            }
        }
    }

    return 0;
}