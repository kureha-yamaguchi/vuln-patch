#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/* H2: ParseSection_Type via m3_ParseModule, plus a parse-idempotence oracle
 * that no sanitizer performs. Keeps the reference harness byte-to-API mapping
 * for the anchored PoC (magic-prefixed input passed straight to m3_ParseModule)
 * and explores a Type-section dialect when the input is not already a module. */

static const uint8_t k_wasm_magic[8] = { 0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00 };

/* Parse the same bytes twice through fresh environments and require the
 * library to agree on whether the module is well-formed. A correct parser is
 * deterministic for identical input; divergence means parse state leaked
 * across a bad/unvalidated span (the root cause under study). */
static int parse_once(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment();
    if (!env) return -2;
    IM3Module module = NULL;
    M3Result r = m3_ParseModule(env, &module, buf, len);
    int ok = (r == m3Err_none && module != NULL) ? 1 : 0;
    if (module && r != m3Err_none) {
        m3_FreeModule(module);
    }
    /* module that parsed OK is owned-but-not-loaded: free it so env teardown
     * does not double-handle it. */
    if (module && r == m3Err_none) {
        m3_FreeModule(module);
    }
    m3_FreeEnvironment(env);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    /* Build the buffer actually handed to the API.
     * If the fuzz input is already a wasm module (PoC case), pass it through
     * UNCHANGED so the anchored crash site is reached exactly as in the
     * reference harness. Otherwise, wrap it inside a Type-section dialect so
     * the fuzzer starts inside ParseSection_Type's span-reading path. */
    const uint8_t *wasm = data;
    size_t wasm_len = size;
    uint8_t *built = NULL;

    int is_module = (size >= 8 && memcmp(data, k_wasm_magic, 8) == 0);

    if (!is_module) {
        /* Carve Type-section controlling fields from the fuzz bytes and let the
         * fuzzer own them (no clamping): numTypes, form, numArgs/numRets LEBs
         * are drawn from the payload tail so truncation is explored. */
        size_t body_len = size;           /* fuzz-owned section body bytes */
        size_t cap = 8 + 1 + 5 + body_len; /* magic + id + size-LEB + body */
        built = (uint8_t *)malloc(cap);
        if (!built) return 0;

        size_t p = 0;
        memcpy(built + p, k_wasm_magic, 8); p += 8;

        built[p++] = 0x01;                /* section id = Type */

        /* section size: declared from the fuzz bytes (first byte), so a bogus
         * size vs. actual body is reachable — the unvalidated-span assumption. */
        uint32_t declared = (uint32_t)data[0];
        /* encode declared as a 1..5 byte LEB */
        do {
            uint8_t b = declared & 0x7f;
            declared >>= 7;
            if (declared) b |= 0x80;
            built[p++] = b;
        } while (declared);

        /* body = remaining fuzz bytes verbatim (numTypes, form, numArgs ...) */
        memcpy(built + p, data + 1, size - 1);
        p += (size - 1);

        wasm = built;
        wasm_len = p;
    }

    /* ---- Anchor: drive the exact bytes into m3_ParseModule / compile path ---- */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, wasm, wasm_len);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* EXPLORE: look up a fuzz-derived name instead of only
                     * "fib", so different functions get compiled (different
                     * wasm/wasmEnd spans fed to ReadLEB_u32 in CompileFunction
                     * and the Compile_* helpers). */
                    char name[16];
                    size_t nlen = size < 15 ? size : 15;
                    for (size_t i = 0; i < nlen; ++i) {
                        uint8_t c = wasm[(i + 9) % wasm_len];
                        name[i] = (c >= 0x20 && c < 0x7f) ? (char)c : 'a';
                    }
                    name[nlen] = 0;
                    if (name[0] == 0) { name[0] = 'f'; name[1] = 0; }

                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, name);

                    /* also drive the canonical lookup to retain the anchor */
                    IM3Function f2 = NULL;
                    (void)m3_FindFunction(&f2, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    /* ---- Oracle: parse determinism (new check, no sanitizer does this) ---- */
    int a = parse_once(wasm, wasm_len);
    int b = parse_once(wasm, wasm_len);
    if (a >= 0 && b >= 0 && a != b) {
        fprintf(stderr, "[oracle:parse-nondeterministic] same bytes parsed to "
                        "different validity: %d vs %d\n", a, b);
        __builtin_trap();
    }

    if (built) free(built);
    return 0;
}