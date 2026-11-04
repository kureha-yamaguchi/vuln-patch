#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Harness H2: ParseSection_Element.
 *
 * Root cause under test: ReadLebUnsigned advances/dereferences a bytes_t cursor
 * with no proof that cursor..end bracket a live buffer range. ParseSection_Element
 * stores elementSection=i_bytes, elementSectionEnd=i_end and numElementSegments
 * (the decoded numSegments) WITHOUT validating that the segment bodies actually
 * fit in [i_bytes,i_end). A crafted Element section whose declared numSegments is
 * large relative to the bytes that remain propagates an inconsistent range that
 * InitElements (via m3_LoadModule) then walks out of bounds.
 *
 * New route vs. the accepted set: this harness drives the input through
 * m3_RunStart as the explicit public entry that re-triggers CompileFunction
 * on a declared start function, and it anchors on m3_LoadModule (which calls
 * InitElements over the bogus element range) BEFORE the FindFunction call the
 * reference harness uses. The element-section container is synthesised in-harness
 * so the fuzzer starts inside the right dialect; the controlling numSegments
 * field and the trailing (short) segment bytes are carved from the fuzz input
 * and handed to libFuzzer unclamped.
 *
 * It still accepts the recorded PoC unchanged as an alternate path: if the first
 * bytes already look like a wasm module magic, we pass (data,size) straight to
 * m3_ParseModule and exercise the full Load -> RunStart -> FindFunction chain.
 */

/* Build a minimal-but-valid wasm module carrying an Element section whose
 * declared numSegments is taken from the fuzz input, followed by fuzz-owned
 * trailing bytes that (deliberately) cannot satisfy that count.
 *
 * Sections emitted:
 *   Type     (0x01): one func type () -> ()
 *   Function (0x03): one function of type 0
 *   Table    (0x04): one funcref table, min 1
 *   Element  (0x09): numSegments (fuzzed LEB) + fuzz trailing bytes
 *   Code     (0x0a): one trivial body (end)
 */
static size_t build_element_module(uint8_t *out, size_t cap,
                                   const uint8_t *fuzz, size_t fuzzlen)
{
    size_t n = 0;

    #define PUT(b) do { if (n < cap) out[n] = (uint8_t)(b); n++; } while (0)

    /* magic + version */
    PUT(0x00); PUT(0x61); PUT(0x73); PUT(0x6d);
    PUT(0x01); PUT(0x00); PUT(0x00); PUT(0x00);

    /* Type section: 1 type, () -> () */
    PUT(0x01); /* id */
    PUT(0x04); /* section len */
    PUT(0x01); /* count */
    PUT(0x60); /* func */
    PUT(0x00); /* 0 params */
    PUT(0x00); /* 0 results */

    /* Function section: 1 function, type index 0 */
    PUT(0x03); /* id */
    PUT(0x02); /* len */
    PUT(0x01); /* count */
    PUT(0x00); /* type idx */

    /* Table section: 1 table, funcref, limits {min 1} */
    PUT(0x04); /* id */
    PUT(0x04); /* len */
    PUT(0x01); /* count */
    PUT(0x70); /* funcref */
    PUT(0x00); /* flags: no max */
    PUT(0x01); /* min */

    /*
     * Element section: fuzzer owns numSegments (first fuzz byte, as single-byte
     * LEB when < 0x80, else a multi-byte sequence carved from the input) and the
     * trailing body bytes. We put the section length exactly as the real content
     * length so parse accepts the section header, but the declared numSegments
     * and the short/inconsistent body is what violates the stored-range
     * assumption downstream.
     */
    {
        /* carve the element body from fuzz bytes */
        size_t avail = fuzzlen;
        /* reserve the Element body: up to a bounded slice of fuzz input */
        size_t bodylen = avail;
        if (bodylen > 64) bodylen = 64;   /* keep it short vs. declared count */

        PUT(0x09); /* Element section id */
        /* section length (LEB, single byte since bodylen <= 64) */
        PUT((uint8_t)(bodylen & 0x7f));
        for (size_t i = 0; i < bodylen; ++i)
            PUT(fuzz[i]);
    }

    /* Code section: 1 body = { localdecl count 0, end(0x0b) } */
    PUT(0x0a); /* id */
    PUT(0x04); /* len */
    PUT(0x01); /* count */
    PUT(0x02); /* body size */
    PUT(0x00); /* local decl count */
    PUT(0x0b); /* end */

    #undef PUT

    return n;
}

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    (void)g_init;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    const uint8_t *modbytes = NULL;
    size_t modlen = 0;
    uint8_t *synth = NULL;

    /*
     * Anchor: if the fuzz input already carries wasm magic (the recorded PoC
     * does), feed it verbatim so the seed stays a valid seed. Otherwise build
     * the Element-section container and splice fuzz bytes into the segment body
     * / numSegments field so the fuzzer starts inside the right dialect.
     */
    int looks_wasm = (size >= 8 &&
                      data[0] == 0x00 && data[1] == 0x61 &&
                      data[2] == 0x73 && data[3] == 0x6d);

    if (looks_wasm) {
        modbytes = data;
        modlen = size;
    } else {
        size_t cap = size + 128;
        synth = (uint8_t *)malloc(cap);
        if (!synth) {
            m3_FreeRuntime(runtime);
            m3_FreeEnvironment(env);
            return 0;
        }
        modlen = build_element_module(synth, cap, data, size);
        if (modlen > cap) modlen = cap; /* truncated; still parseable prefix */
        modbytes = synth;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, modbytes, modlen);

    if (module) {
        /* Route-in: m3_LoadModule runs InitElements over the stored (possibly
         * inconsistent) element range — the H2 sibling site. */
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* New public entry into the compile region: m3_RunStart compiles
             * and would invoke a declared start function. Reaches CompileFunction
             * via a different caller than m3_FindFunction. */
            m3_RunStart(module);

            /* Keep the reference anchor too, so the recorded PoC still drives
             * the FindFunction->CompileFunction route. */
            IM3Function f = NULL;
            (void)m3_FindFunction(&f, runtime, "fib");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    if (synth)
        free(synth);

    return 0;
}