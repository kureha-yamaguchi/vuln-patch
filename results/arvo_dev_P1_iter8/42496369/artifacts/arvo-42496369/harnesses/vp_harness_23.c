#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H1: InitElements span-trust sibling probe.
 *
 * Route: build a wasm module whose Element section (id 9) declares >=1 segment
 * but whose segment body (index / offset-expr / numElements / functionIndex)
 * is carved straight from the fuzz bytes and may be short or bogus.
 * m3_LoadModule() -> InitElements() iterates numElementSegments times calling
 * ReadLEB_u32 over elementSection..elementSectionEnd with only the ptr<i_end
 * guard -- the root-cause assumption under test.
 *
 * New route vs. existing set: this harness ALSO drives the same loaded module
 * through m3_RunStart() as a distinct public entry point (reaches CompileFunction
 * via the start-function path), before the generic fib lookup, so on the fixed
 * build the fuzzer continues exploring that path.
 *
 * Oracle: m3_ParseModule on identical bytes must return an identical result
 * code; a mismatch indicates nondeterministic handling of the trusted span.
 */

static uint8_t *build_module(const uint8_t *data, size_t size, size_t *out_len)
{
    /* Fixed scaffold: magic/version, a Type section, a Function section,
       a Code section, then an Element section whose body is fuzzer-owned. */
    static const uint8_t prefix[] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, /* \0asm v1 */

        /* Type section (id 1): one type () -> () */
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,

        /* Function section (id 3): one function, type 0 */
        0x03, 0x02, 0x01, 0x00,

        /* Code section (id 10): one body: size=2, locals=0, end(0x0b) */
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,

        /* Element section header (id 9). Length + contents are spliced:
           we write the section id here and let the body carry the
           fuzzer-owned count and segment bytes. */
        0x09
    };

    /* The element-section body is everything we hand over from the fuzzer.
       We prepend a one-byte section length so the parser accepts the span;
       the content (segment count + segment fields) is fuzzer-controlled,
       deliberately possibly truncated / inconsistent. */
    size_t body_max = size;               /* fuzzer bytes become the elem body */
    if (body_max > 250) body_max = 250;   /* keep the length byte single-byte */

    size_t total = sizeof(prefix) + 1 /*len*/ + body_max;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NULL;

    size_t off = 0;
    memcpy(buf + off, prefix, sizeof(prefix));
    off += sizeof(prefix);

    /* Element section length byte (claims body_max bytes follow). The real
       bytes may be fewer in semantic content, letting the declared segment
       count exceed the usable span -- exactly the H1 condition. */
    buf[off++] = (uint8_t)body_max;

    if (body_max)
        memcpy(buf + off, data, body_max);
    off += body_max;

    *out_len = off;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 128 * 1024)
        return 0;

    size_t mod_len = 0;
    uint8_t *mod = build_module(data, size, &mod_len);
    if (!mod)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(mod);
        return 0;
    }

    /* Oracle pass: parse the same bytes twice into throwaway modules and
       compare result codes. Any correct parser is deterministic for a fixed
       byte string; a disagreement signals span/state confusion. */
    {
        IM3Module m_a = NULL, m_b = NULL;
        M3Result r_a = m3_ParseModule(env, &m_a, mod, mod_len);
        M3Result r_b = m3_ParseModule(env, &m_b, mod, mod_len);

        int ok_a = (r_a == m3Err_none);
        int ok_b = (r_b == m3Err_none);
        if (ok_a != ok_b) {
            fprintf(stderr,
                    "[oracle:parse-determinism] m3_ParseModule disagreed on "
                    "identical input (a=%s b=%s)\n",
                    r_a ? r_a : "ok", r_b ? r_b : "ok");
            /* Parsed modules are not owned by any runtime yet; free them. */
            if (m_a) m3_FreeModule(m_a);
            if (m_b) m3_FreeModule(m_b);
            abort();
        }
        if (m_a) m3_FreeModule(m_a);
        if (m_b) m3_FreeModule(m_b);
    }

    /* Primary route: parse + load (drives InitElements over the element span). */
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, mod_len);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* NEW ROUTE: exercise the start-function entry point
                   explicitly. m3_RunStart -> (if a start fn is present)
                   CompileFunction, reaching the same LEB readers over the
                   code span on a different public call path than fib lookup. */
                m3_RunStart(module);

                /* Then the reference-style lookup to keep the anchor path. */
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "fib");
            } else {
                /* load failed: module not owned by runtime, free it. */
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }

    m3_FreeEnvironment(env);
    free(mod);
    return 0;
}