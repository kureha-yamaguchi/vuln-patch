#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H1: InitElements sibling-bug probe.
 *
 * Root cause: InitElements loops io_module->numElementSegments times calling
 * ReadLEB_u32 over (elementSection .. elementSectionEnd) without re-checking
 * that those pointers are non-NULL / consistent with the declared count. A
 * declared segment count larger than the actual encoded bytes makes
 * ReadLebUnsigned walk a stale/NULL region.
 *
 * Route taken here differs from the recorded PoC (which reaches InitElements
 * indirectly via the 0xfc extended opcode during function-body compilation):
 * we drive InitElements DIRECTLY through m3_LoadModule, by building a module
 * whose element section (id 9) declares a large segment count but carries a
 * truncated body. The fuzzer owns the count LEB and segment-field LEBs.
 *
 * To make this a REAL new route (and not just re-find the anchor) we build the
 * container entirely in-harness around a fixed valid wasm header, splice the
 * fuzz bytes into the element-section body, and call m3_LoadModule (which runs
 * InitElements) before we ever reach any compile path.
 */

/* wasm leb128 unsigned write helper (small values only). */
static size_t put_uleb(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    (void)inited;

    if (size < 4)
        return 0;

    /*
     * Carve controlling fields from the fuzz input:
     *   byte[0]      -> declared element segment count (the field whose
     *                   over-large value violates InitElements' assumption)
     *   byte[1]      -> number of trailing payload bytes to actually emit in
     *                   the element section body (truncation knob)
     *   byte[2..]    -> raw element-section body bytes (segment index /
     *                   numElements / functionIndex LEBs) — given to the
     *                   fuzzer unclamped.
     */
    uint32_t declared_count = data[0];          /* 0..255, intentionally large vs body */
    size_t body_avail = data[1];                /* how many real body bytes we splice  */
    const uint8_t *body_src = data + 2;
    size_t body_src_len = size - 2;
    if (body_avail > body_src_len)
        body_avail = body_src_len;

    /* Build the module container in a stack buffer. */
    uint8_t mod[512];
    size_t p = 0;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    for (size_t i = 0; i < 8; ++i) mod[p++] = hdr[i];

    /* --- Type section (id 1): one type "() -> ()" so a function can exist. --- */
    {
        uint8_t sec[16];
        size_t s = 0;
        sec[s++] = 0x01;      /* count = 1 type */
        sec[s++] = 0x60;      /* func type */
        sec[s++] = 0x00;      /* 0 params */
        sec[s++] = 0x00;      /* 0 results */
        mod[p++] = 0x01;      /* section id: type */
        p += put_uleb(mod + p, (uint32_t)s);
        for (size_t i = 0; i < s; ++i) mod[p++] = sec[i];
    }

    /* --- Function section (id 3): one function using type 0. --- */
    {
        uint8_t sec[8];
        size_t s = 0;
        sec[s++] = 0x01;      /* count = 1 */
        sec[s++] = 0x00;      /* type index 0 */
        mod[p++] = 0x03;
        p += put_uleb(mod + p, (uint32_t)s);
        for (size_t i = 0; i < s; ++i) mod[p++] = sec[i];
    }

    /* --- Table section (id 4): one funcref table so element init has a target. --- */
    {
        uint8_t sec[8];
        size_t s = 0;
        sec[s++] = 0x01;      /* count = 1 table */
        sec[s++] = 0x70;      /* funcref */
        sec[s++] = 0x00;      /* limits: flags=0 (no max) */
        sec[s++] = 0x01;      /* min = 1 */
        mod[p++] = 0x04;
        p += put_uleb(mod + p, (uint32_t)s);
        for (size_t i = 0; i < s; ++i) mod[p++] = sec[i];
    }

    /*
     * --- Element section (id 9): THE TARGET ---
     * Declare `declared_count` segments but splice only `body_avail` body
     * bytes after the count LEB. InitElements will loop declared_count times
     * over a body that may run out, forcing ReadLebUnsigned / ReadLEB_u32 to
     * read at/past elementSectionEnd.
     */
    {
        uint8_t body[300];
        size_t s = 0;
        s += put_uleb(body + s, declared_count);     /* segment count */
        for (size_t i = 0; i < body_avail && s < sizeof(body); ++i)
            body[s++] = body_src[i];

        if (p + 1 + 5 + s < sizeof(mod)) {
            mod[p++] = 0x09;                          /* section id: element */
            p += put_uleb(mod + p, (uint32_t)s);
            for (size_t i = 0; i < s; ++i) mod[p++] = body[i];
        }
    }

    /* --- Code section (id 10): one trivial body "end". --- */
    {
        uint8_t sec[8];
        size_t s = 0;
        sec[s++] = 0x01;      /* 1 function body */
        sec[s++] = 0x02;      /* body size = 2 */
        sec[s++] = 0x00;      /* 0 local decls */
        sec[s++] = 0x0b;      /* end */
        mod[p++] = 0x0a;
        p += put_uleb(mod + p, (uint32_t)s);
        for (size_t i = 0; i < s; ++i) mod[p++] = sec[i];
    }

    /* Run the library the same way the reference harness does. */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, p);
        if (module) {
            /* m3_LoadModule runs InitElements over our crafted element section. */
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /* Keep a compile path available too, but the interesting work
                 * (InitElements) already ran during load above. */
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "unused");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}