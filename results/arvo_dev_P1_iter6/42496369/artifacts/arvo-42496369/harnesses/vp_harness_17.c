#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

/*
 * Harness H10: ParseSection_Function.
 *
 * Root cause under test: ReadLebUnsigned / ReadLEB_u32 advance a bytes_t
 * cursor against an end pointer without ever re-checking that each decode
 * leaves the cursor in-bounds, and callers trust LEB-encoded counts against
 * the remaining section bytes. ParseSection_Function reads numFunctions
 * (LEB_u32) then loops that many times reading a funcTypeIndex (LEB_u32)
 * from the same i_bytes/i_end range. A crafted Function section whose
 * declared count far exceeds the bytes physically present drives those
 * reads to (or past) i_end along a parse path the element-specific fix
 * likely did not harden.
 *
 * Route differs from the recorded PoC: the PoC reached ReadLEB_u32 via
 * m3_FindFunction -> CompileFunction -> ... -> InitElements. This harness
 * reaches a parallel ReadLEB_u32 caller purely inside m3_ParseModule, by
 * emitting a WebAssembly module whose Function section (id 0x03) is driven
 * from the fuzz bytes.
 *
 * Anchor: the fuzz bytes are still fed as the module body, so the recorded
 * PoC remains a valid seed; we splice a controllable Function section in
 * front and let the fuzzer own the count and index bytes.
 */

static int g_init = 0;
static IM3Environment g_env = NULL;

/* Emit an unsigned LEB128 value into buf at *pos, bounded by cap. */
static void emit_leb(uint8_t *buf, size_t *pos, size_t cap, uint64_t v)
{
    do {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) b |= 0x80;
        if (*pos < cap) buf[(*pos)++] = b;
    } while (v && *pos < cap);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    if (!g_init) {
        g_env = m3_NewEnvironment();
        g_init = 1;
    }
    if (!g_env)
        return 0;

    /*
     * Carve the controlling field for ParseSection_Function:
     *   - first 4 bytes: raw numFunctions (fuzzer owns it, NOT clamped).
     *   - remaining bytes: raw payload used as the truncated index list
     *     AND as the tail of the module (so mutations keep flowing through).
     */
    uint32_t numFunctions =
        (uint32_t)data[0]        |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16)|
        ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Build a module: magic + version + Type section + Function section. */
    static uint8_t mod[256 * 1024 + 64];
    size_t pos = 0;
    size_t cap = sizeof(mod);

    /* \0asm */
    mod[pos++] = 0x00; mod[pos++] = 0x61; mod[pos++] = 0x73; mod[pos++] = 0x6d;
    /* version 1 */
    mod[pos++] = 0x01; mod[pos++] = 0x00; mod[pos++] = 0x00; mod[pos++] = 0x00;

    /* Type section (id 1): one type "() -> ()" so Module_AddFunction has
       something plausible to reference, though the point is reaching the
       count-trust loop before any validation bites. */
    {
        /* payload: numTypes=1, form=0x60, numParams=0, numResults=0 */
        uint8_t tsec[] = { 0x01, 0x60, 0x00, 0x00 };
        if (pos + 2 + sizeof(tsec) < cap) {
            mod[pos++] = 0x01;                 /* section id: Type */
            mod[pos++] = (uint8_t)sizeof(tsec);/* section size */
            for (size_t i = 0; i < sizeof(tsec); ++i)
                mod[pos++] = tsec[i];
        }
    }

    /*
     * Function section (id 3). We build its body separately so we can write
     * the correct section length, but we deliberately make numFunctions
     * (fuzzer-controlled, possibly huge) far exceed the index bytes we emit.
     * This is exactly the inconsistency ParseSection_Function fails to guard:
     * the LEB_u32 index reads walk i_bytes toward / past i_end.
     */
    {
        static uint8_t fbody[256 * 1024 + 64];
        size_t fpos = 0;
        size_t fcap = sizeof(fbody);

        /* numFunctions as LEB128 (unclamped fuzzer value) */
        emit_leb(fbody, &fpos, fcap, (uint64_t)numFunctions);

        /* A truncated / partial index list drawn from the fuzz payload.
           We copy only a bounded slice so the declared count exceeds the
           bytes actually present. */
        size_t copy = payload_len;
        if (copy > 64) copy = 64;           /* keep the list short/truncated */
        for (size_t i = 0; i < copy && fpos < fcap; ++i)
            fbody[fpos++] = payload[i];

        /* Splice the function section into the module with its real length. */
        if (pos + 1 < cap) {
            mod[pos++] = 0x03;              /* section id: Function */
            emit_leb(mod, &pos, cap, (uint64_t)fpos);
            for (size_t i = 0; i < fpos && pos < cap; ++i)
                mod[pos++] = fbody[i];
        }

        /* Append the remaining fuzz payload verbatim as trailing section
           bytes so mutation keeps exploring other section parsers too
           (this is where the original PoC's section stream lives). */
        for (size_t i = 0; i < payload_len && pos < cap; ++i)
            mod[pos++] = payload[i];
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(g_env, &module, mod, (uint32_t)pos);

    if (module) {
        if (result == m3Err_none) {
            /* If parse somehow succeeded, exercise the load path too so the
               stored ranges get walked again (sibling count-trust sites). */
            IM3Runtime runtime = m3_NewRuntime(g_env, 128, NULL);
            if (runtime) {
                M3Result lr = m3_LoadModule(runtime, module);
                if (lr != m3Err_none) {
                    m3_FreeModule(module);
                    module = NULL;
                }
                m3_FreeRuntime(runtime);
                module = NULL; /* runtime owns module on success */
            } else {
                m3_FreeModule(module);
            }
        } else {
            m3_FreeModule(module);
        }
    }

    return 0;
}