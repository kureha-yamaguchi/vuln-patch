//
//  H2 sibling-bug harness for wasm3 ReadLEB_u32 root cause.
//
//  Route: LLVMFuzzerTestOneInput -> m3_ParseModule -> m3_LoadModule ->
//         m3_FindFunction -> CompileFunction -> CompileBlockStatements ->
//         (operator compiler e.g. Compile_BranchTable / Compile_Branch /
//          Compile_GetLocal / Compile_Load_Store) -> ReadLEB_u32 -> ReadLebUnsigned
//
//  We keep the reference harness's bytes-to-API mapping (data,size passed
//  straight to m3_ParseModule), so the recorded PoC remains a valid seed.
//  But instead of letting the fuzzer discover the whole module layout, we
//  build a minimal valid type+function+code container in the harness and
//  splice the fuzz bytes into the FUNCTION BODY, so the fuzzer starts inside
//  the right dialect: a code-section body full of operators whose LEB
//  immediates sit right at wasmEnd. This drives ReadLEB_u32 reads over an
//  o->wasm/o->wasmEnd pair that can be exhausted mid-operator.
//
//  We ALSO (anchor) feed the raw (data,size) directly on the first branch so
//  that the seeded PoC is replayed verbatim through the generic path.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

static void run_module(const uint8_t *mod, size_t modlen)
{
    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (runtime)
    {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule (env, &module, mod, (uint32_t) modlen);
        if (module)
        {
            result = m3_LoadModule (runtime, module);
            if (result == m3Err_none)
            {
                /* Drive compilation of the function body: this is the path
                   through CompileFunction -> CompileBlockStatements ->
                   operator compilers -> ReadLEB_u32. */
                IM3Function f = NULL;
                (void) m3_FindFunction (&f, runtime, "f");
                /* Try a couple of alternate names in case the module names
                   its export differently; harmless if not found. */
                if (!f)
                {
                    f = NULL;
                    (void) m3_FindFunction (&f, runtime, "main");
                }
            }
            else
            {
                m3_FreeModule (module);
            }
        }
        m3_FreeRuntime (runtime);
    }
    m3_FreeEnvironment (env);
}

/*
 * Build a minimal wasm module whose single function body is formed from the
 * fuzzer-controlled bytes. The body is given a declared size that places
 * wasmEnd right where the fuzz payload ends, so any operator whose LEB
 * immediate runs off the end exercises ReadLEB_u32 at the boundary.
 *
 * Layout:
 *   magic+version
 *   type section:   1 type  () -> ()
 *   function section: 1 func of type 0
 *   export section: export func 0 as "f"
 *   code section:   1 body: local-count=0, then fuzz bytes as the opcode
 *                   stream (operators + truncated LEB immediates).
 */
static size_t build_module(uint8_t *out, size_t out_cap,
                           const uint8_t *body, size_t body_len)
{
    size_t p = 0;

    /* clamp body so sizes stay encodable in a single LEB byte region */
    if (body_len > 0xFFFF)
        body_len = 0xFFFF;

    /* --- header --- */
    static const uint8_t hdr[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    if (p + 8 > out_cap) return 0;
    memcpy (out + p, hdr, 8); p += 8;

    /* --- type section (id 1): one type () -> () --- */
    {
        static const uint8_t sec[] = {
            0x01,             /* section id: type */
            0x04,             /* section size */
            0x01,             /* count */
            0x60, 0x00, 0x00  /* func: 0 params, 0 results */
        };
        if (p + sizeof(sec) > out_cap) return 0;
        memcpy (out + p, sec, sizeof(sec)); p += sizeof(sec);
    }

    /* --- function section (id 3): one func, type 0 --- */
    {
        static const uint8_t sec[] = {
            0x03,  /* section id: function */
            0x02,  /* section size */
            0x01,  /* count */
            0x00   /* type index 0 */
        };
        if (p + sizeof(sec) > out_cap) return 0;
        memcpy (out + p, sec, sizeof(sec)); p += sizeof(sec);
    }

    /* --- export section (id 7): export func 0 as "f" --- */
    {
        static const uint8_t sec[] = {
            0x07,  /* section id: export */
            0x05,  /* section size */
            0x01,  /* count */
            0x01, 0x66, /* name len 1, "f" */
            0x00,  /* kind: func */
            0x00   /* func index 0 */
        };
        if (p + sizeof(sec) > out_cap) return 0;
        memcpy (out + p, sec, sizeof(sec)); p += sizeof(sec);
    }

    /* --- code section (id 10) ---
     * body = [local_count=0][ fuzz bytes ]
     * The code-section "function body size" and "section size" fields use
     * LEB varints; we emit them in 2-byte/multi-byte form generically.
     */
    {
        /* body content size = 1 (local decl count byte) + body_len */
        size_t content = 1 + body_len;

        /* encode body size as unsigned LEB128 */
        uint8_t bodysize_leb[5]; size_t bs = 0;
        {
            size_t v = content;
            do {
                uint8_t b = v & 0x7f; v >>= 7;
                if (v) b |= 0x80;
                bodysize_leb[bs++] = b;
            } while (v && bs < sizeof(bodysize_leb));
        }

        /* section payload = count(1) + bodysize_leb + content */
        size_t payload = 1 + bs + content;

        /* encode section payload size as unsigned LEB128 */
        uint8_t secsize_leb[5]; size_t ss = 0;
        {
            size_t v = payload;
            do {
                uint8_t b = v & 0x7f; v >>= 7;
                if (v) b |= 0x80;
                secsize_leb[ss++] = b;
            } while (v && ss < sizeof(secsize_leb));
        }

        if (p + 1 + ss + payload > out_cap) return 0;

        out[p++] = 0x0a;                          /* code section id */
        memcpy (out + p, secsize_leb, ss); p += ss;
        out[p++] = 0x01;                          /* 1 function body */
        memcpy (out + p, bodysize_leb, bs); p += bs;
        out[p++] = 0x00;                          /* local decl count = 0 */
        if (body_len)
        {
            memcpy (out + p, body, body_len);
            p += body_len;
        }
    }

    return p;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Selector byte picks the route; everything else is payload.  This keeps
       the fuzzer able to flip between anchoring on the raw PoC and exploring
       the constructed-body route, while mutations freely vary both. */
    uint8_t mode = data[0] & 1;

    if (mode == 0)
    {
        /* ANCHOR: replay the raw bytes exactly as the reference harness does.
           The recorded PoC (which already carries its own element+code
           sections) stays a valid, triggering seed through the generic path. */
        run_module (data, size);
        return 0;
    }

    /* EXPLORE: build a well-formed container whose function body is the fuzz
       stream, so ReadLEB_u32 is driven over o->wasm/o->wasmEnd set from a body
       that can end mid-operator (br_table / br / local / load-store immediates
       truncated right at wasmEnd). */
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    size_t cap = body_len + 64;
    uint8_t *mod = (uint8_t *) malloc (cap);
    if (!mod)
        return 0;

    size_t modlen = build_module (mod, cap, body, body_len);
    if (modlen)
        run_module (mod, modlen);

    free (mod);
    return 0;
}