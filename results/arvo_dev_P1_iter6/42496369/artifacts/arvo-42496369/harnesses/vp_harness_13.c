#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H8: Read_utf8 (source/m3_core.c)
 *
 * Root cause: ReadLebUnsigned advances/dereferences a bytes_t cursor trusting
 * that cursor..i_end bracket a valid in-bounds range. Read_utf8 is a parallel
 * caller: it ReadLEB_u32s a utf8Length from the shared cursor and then forms
 * ptr + utf8Length. If the name-length LEB decode leaves the cursor past the
 * real buffer end, the same unchecked-end assumption applies.
 *
 * Route: m3_ParseModule over a module with an Import section (id 0x02) whose
 * module/field name LEB lengths are inconsistent with remaining bytes. Import
 * name parsing calls Read_utf8, which is NOT reached by the InitElements /
 * CompileFunction crash paths the other harnesses take.
 *
 * We build the import-section container here (fixed wasm header + Type section
 * so the module is well-formed enough to progress, then an Import section whose
 * body is spliced from fuzz bytes) and feed it to m3_ParseModule. Separately we
 * also run the reference harness's exact byte-to-API mapping on the raw PoC so
 * the recorded crash anchor stays live.
 */

static void run_reference_path(const uint8_t *data, size_t size)
{
    /* Exact byte-to-API mapping from the reference fuzz target. */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return;
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, data, size);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

static void run_import_path(const uint8_t *data, size_t size)
{
    /*
     * Build a module whose Import section body is fuzzer-controlled, so the
     * name-length LEBs (the controlling fields for Read_utf8) come straight
     * from the input and are NOT clamped to anything safe.
     */
    size_t cap = size + 64;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) return;

    size_t n = 0;

    /* magic + version */
    static const uint8_t header[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    memcpy(mod + n, header, 8); n += 8;

    /* Type section (id 0x01): one func type () -> () so later refs resolve. */
    mod[n++] = 0x01;          /* section id: Type */
    mod[n++] = 0x04;          /* section size */
    mod[n++] = 0x01;          /* count: 1 type */
    mod[n++] = 0x60;          /* func form */
    mod[n++] = 0x00;          /* num params */
    mod[n++] = 0x00;          /* num results */

    /*
     * Import section (id 0x02). The body is taken verbatim from the fuzz
     * input, so the fuzzer owns:
     *   - numImports LEB
     *   - per-import module-name length LEB + bytes
     *   - per-import field-name length LEB + bytes
     *   - import kind + type index
     * These name-length LEBs are exactly the values Read_utf8 decodes; an
     * inconsistent length drives ptr/utf8Length past i_end.
     */
    mod[n++] = 0x02;          /* section id: Import */

    /* Declared section size = whatever remains of the fuzz payload (controlled). */
    size_t body_len = size;   /* fuzzer owns this length vs actual bytes */
    if (body_len > 127) body_len = 127;   /* single-byte LEB for the section size */
    mod[n++] = (uint8_t)body_len;

    /* Splice fuzz bytes as the import-section body. We copy up to 'size' bytes
     * regardless of the declared body_len, so declared-vs-actual can disagree. */
    size_t copy = size;
    if (n + copy > cap) copy = cap - n;
    memcpy(mod + n, data, copy);
    n += copy;

    IM3Environment env = m3_NewEnvironment();
    if (!env) { free(mod); return; }
    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, n);
        if (module) {
            /* Drive it deeper too, exercising the same parsed state. */
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    free(mod);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* New route first: parse a fuzzer-controlled Import section so that
     * Read_utf8 sees inconsistent name-length LEBs. On the fixed build this
     * runs fully and lets the fuzzer explore import-name parsing. */
    run_import_path(data, size);

    /* Anchor: feed the raw bytes to the API exactly as the reference harness
     * does, so the recorded PoC still reaches its site on the vulnerable
     * build. */
    run_reference_path(data, size);

    return 0;
}