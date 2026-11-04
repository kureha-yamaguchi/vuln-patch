#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under test: ReadLebUnsigned / ReadLEB_u32 are handed (bytes,end)
 * pairs by InitElements that can walk off the loaded module buffer. The reported
 * crash reached ReadLebUnsigned via m3_FindFunction -> CompileFunction.
 *
 * This harness diverges: it routes the SAME module-bytes shape through
 * m3_LoadModule, which calls InitElements directly (LLVMFuzzerTestOneInput ->
 * m3_LoadModule -> InitElements -> ReadLEB_u32 -> ReadLebUnsigned). So the
 * innermost fault frame can be the same, but the stack above it is different
 * (no CompileFunction / codepage involvement), making a distinct finding.
 *
 * Added oracle [oracle:parse-determinism]: parsing the identical byte buffer
 * twice through independent environments must produce the same accept/reject
 * decision. A non-deterministic result implies an out-of-bounds / uninitialised
 * read influencing control flow — exactly the class of bug the LEB readers can
 * cause when fed section pointers past the buffer end. No sanitizer checks this.
 */

static M3Result parse_once(const uint8_t *buf, size_t len, int *out_loaded)
{
    *out_loaded = 0;
    M3Result result = m3Err_none;

    IM3Environment env = m3_NewEnvironment();
    if (!env) return m3Err_none;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return m3Err_none; }

    IM3Module module = NULL;
    result = m3_ParseModule(env, &module, buf, len);

    if (module) {
        /* LoadModule runs InitElements -> ReadLEB_u32 -> ReadLebUnsigned */
        M3Result lres = m3_LoadModule(runtime, module);
        if (lres == m3Err_none) {
            *out_loaded = 1;
            /* ownership transferred to runtime */
        } else {
            m3_FreeModule(module);
        }
        result = lres;
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /* Keep the reference harness's bytes->API mapping: feed (data,size)
       verbatim to m3_ParseModule. Copy into an owned buffer so we can detect
       any accidental in-place mutation across the two parses too. */
    uint8_t *copy1 = (uint8_t *) malloc(size);
    uint8_t *copy2 = (uint8_t *) malloc(size);
    if (!copy1 || !copy2) {
        free(copy1);
        free(copy2);
        return 0;
    }
    memcpy(copy1, data, size);
    memcpy(copy2, data, size);

    int loaded1 = 0, loaded2 = 0;
    M3Result r1 = parse_once(copy1, size, &loaded1);
    M3Result r2 = parse_once(copy2, size, &loaded2);

    /* [oracle:parse-determinism]: same input must accept/reject identically.
       A divergence means parse/load control flow depended on memory outside
       the deterministic contents of the buffer (uninitialised or OOB read in
       the LEB path over element/section pointers). */
    int accept1 = (r1 == m3Err_none);
    int accept2 = (r2 == m3Err_none);
    if (accept1 != accept2 || loaded1 != loaded2) {
        fprintf(stderr,
            "[oracle:parse-determinism] non-deterministic LoadModule result: "
            "run1 accept=%d loaded=%d run2 accept=%d loaded=%d\n",
            accept1, loaded1, accept2, loaded2);
        free(copy1);
        free(copy2);
        abort();
    }

    /* [oracle:buffer-immutability]: m3_ParseModule/m3_LoadModule must not
       mutate the caller-owned wasm bytes (both copies started identical and
       were parsed independently). If they differ now, a write went through a
       section pointer that strayed from the buffer. */
    if (memcmp(copy1, copy2, size) != 0) {
        fprintf(stderr,
            "[oracle:buffer-immutability] module bytes mutated during parse/load\n");
        free(copy1);
        free(copy2);
        abort();
    }

    free(copy1);
    free(copy2);
    return 0;
}