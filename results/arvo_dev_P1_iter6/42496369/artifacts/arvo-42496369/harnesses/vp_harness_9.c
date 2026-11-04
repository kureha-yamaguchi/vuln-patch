//
// H7 harness: ParseSection_Type sibling-bug probe for wasm3.
//
// Root cause under study: ReadLebUnsigned advances/dereferences a bytes_t
// cursor without a self-contained bounds guarantee; its callers trust that
// the stored section range is consistent. ParseSection_Type is a parallel
// site: it reads numTypes / numArgs / numRets as LEB_u32 against i_end and
// allocates a VLA argTypes[numArgs+1], then loops numArgs/numRets times
// pulling ReadLEB_i7 from the same cursor.
//
// Route: build a module whose Type section (id 0x01) carries fuzzer-owned
// LEB count bytes right up against the buffer edge, then drive it through
// m3_ParseModule. We also open a NOT-YET-USED project entry point in the
// region: m3_RunStart, invoked against the parsed/loaded module so the
// whole pipeline runs on the fixed build.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

// LEB128 unsigned writer into a caller buffer; returns bytes written.
static size_t emit_leb_u32(uint8_t *out, uint32_t v) {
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
    // Need some control bytes plus payload.
    if (size < 12 || size > 256 * 1024)
        return 0;

    // --- carve controlling fields from the fuzz input ---
    // Give libFuzzer full range over numTypes / numArgs / numRets by reading
    // them straight from the input; do NOT clamp to "safe" values.
    uint32_t numTypes =
        ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t numArgs =
        ((uint32_t)data[4]) | ((uint32_t)data[5] << 8) |
        ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t numRets =
        ((uint32_t)data[8]) | ((uint32_t)data[9] << 8) |
        ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    // --- build the Type section body in a scratch buffer ---
    // Body layout (what ParseSection_Type consumes):
    //   LEB numTypes
    //   then per type:
    //     form (i7, must be -32 == 0x60 to pass the MVP check)
    //     LEB numArgs
    //     numArgs * i7 arg types
    //     LEB numRets
    //     numRets * i7 ret types
    //
    // We emit the first type entry fully from fuzzer-controlled counts and
    // then splice in the raw fuzz payload as the arg/ret type bytes. The
    // declared counts can far exceed the real bytes, so the cursor is driven
    // toward / past i_end exactly as the root cause requires.
    uint8_t sec[64];
    size_t s = 0;
    s += emit_leb_u32(sec, numTypes);
    sec[s++] = 0x60;                 // form: func (i7 -32)
    s += emit_leb_u32(sec + s, numArgs);
    // leave numRets to be derived from payload tail; we place it after the
    // (truncated) arg bytes region. Since body is short and counts large,
    // the arg loop will typically race past the section bytes first.
    s += emit_leb_u32(sec + s, numRets);

    // --- assemble the full module ---
    // magic + version + section id 0x01 + LEB section size + body + payload
    uint8_t body[128];
    size_t b = 0;
    if (s > sizeof(body)) return 0;
    memcpy(body, sec, s);
    b = s;

    // section size covers body prefix PLUS the spliced payload
    size_t section_payload = b + payload_len;

    size_t total = 8 /* magic+version */
                 + 1 /* section id */
                 + 5 /* max LEB for size */
                 + section_payload;

    uint8_t *mod = (uint8_t *)malloc(total);
    if (!mod) return 0;

    size_t p = 0;
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d; // \0asm
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00; // version 1
    mod[p++] = 0x01; // section id: Type

    uint8_t lebsz[5];
    size_t lebn = emit_leb_u32(lebsz, (uint32_t)section_payload);
    memcpy(mod + p, lebsz, lebn);
    p += lebn;

    memcpy(mod + p, body, b);
    p += b;
    memcpy(mod + p, payload, payload_len);
    p += payload_len;

    // --- drive the real API ---
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)p);
            if (module) {
                // New route: run the module through LoadModule + RunStart,
                // a public entry point this set has not yet driven into the
                // region via a Type-section-first container.
                M3Result lr = m3_LoadModule(runtime, module);
                if (lr == m3Err_none) {
                    // m3_RunStart compiles the start function if present,
                    // reaching CompileFunction -> ReadLEB_u32 via a path the
                    // generic fuzz target does not take.
                    (void)m3_RunStart(module);

                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "main");
                } else {
                    m3_FreeModule(module);
                }
            }
            (void)result;
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}