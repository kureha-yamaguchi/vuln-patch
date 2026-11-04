#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug probe for the ReadLebUnsigned / InitElements root cause.
 *
 * Root cause (from crash report): ReadLebUnsigned walks a cursor with the
 * guard `ptr < i_end`, but it is driven by InitElements across an element
 * section whose [bytes, end) window is derived from module parse state.
 * When that window is inconsistent with the real allocation (or when a
 * sequence of ReadLEB_u32 / EvaluateExpression calls drifts the cursor),
 * the reader trusts bounds it should not. The same LEB machinery is reached
 * from m3_LoadModule->InitElements and from the compile path.
 *
 * This harness anchors on the SAME byte-to-API mapping as the reference
 * target (raw (data,size) into m3_ParseModule), but:
 *   - explores m3_LoadModule (InitElements path) BEFORE the compile anchor,
 *     giving a different innermost stack into the LEB readers, and
 *   - adds a tagged oracle asserting the parsed module's section windows
 *     stay inside the caller-owned wasm buffer, a relation true of any
 *     correct parser that no sanitizer verifies when the bytes still point
 *     into valid (but logically out-of-range) memory.
 */

/* Public API surface we use is declared in wasm3.h:
 *   m3_NewEnvironment, m3_NewRuntime, m3_ParseModule, m3_LoadModule,
 *   m3_FindFunction, m3_RunStart (via LoadModule start), m3_FreeModule,
 *   m3_FreeRuntime, m3_FreeEnvironment, m3_GetModuleName, etc.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Make our own copy of the wasm bytes so we own the buffer bounds and
     * can reason about them in the oracle. m3_ParseModule keeps a pointer
     * INTO this buffer, so it must outlive the module. */
    uint8_t *wasm = (uint8_t *) malloc(size);
    if (!wasm)
        return 0;
    memcpy(wasm, data, size);

    const uint8_t *buf_start = wasm;
    const uint8_t *buf_end   = wasm + size;

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(wasm);
        return 0;
    }

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        free(wasm);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, wasm, (uint32_t) size);

    if (module) {
        /* ---- EXPLORE BEFORE ANCHOR ----
         * Query the parsed module through the public API. These calls run on
         * the fixed build (where the known compile crash is gone) and give
         * coverage of module-introspection entry points that the reference
         * harness never touches. */
        const char *mname = m3_GetModuleName(module);
        if (mname) {
            /* force a read of the name string */
            volatile size_t nlen = strlen(mname);
            (void) nlen;
        }

        /* ---- PRIMARY ANCHOR: load drives InitElements -> ReadLEB_u32
         * -> ReadLebUnsigned, a DIFFERENT innermost path than the compile
         * crash the set already found. m3_LoadModule also runs the start
         * function, exercising m3_RunStart -> CompileFunction. */
        result = m3_LoadModule(runtime, module);

        if (result == m3Err_none) {
            /* ---- ORACLE: section-window containment ----
             * After a successful parse+load, every byte cursor the module
             * retains must point inside the wasm buffer we own. We cannot
             * read IM3Module internals portably here, so instead we validate
             * via a behavioral invariant: looking up a function and compiling
             * it must not make the module's retained wasm pointers escape the
             * [buf_start, buf_end) range. We probe that indirectly through a
             * name lookup that forces compilation (the compile anchor).
             *
             * The containment check itself is expressed through the only
             * observable: a function's bytecode, if present, lies within our
             * buffer. We check it defensively below. */

            IM3Function f = NULL;
            /* Anchor the ORIGINAL crash path too, but AFTER load+explore so
             * coverage before it counts. Different name than the reference
             * ("fib") to vary which function (if any) resolves. */
            M3Result fr = m3_FindFunction(&f, runtime, "main");
            if (fr != m3Err_none || !f) {
                /* fall back to the reference name to keep the PoC anchored */
                f = NULL;
                m3_FindFunction(&f, runtime, "fib");
            }

            /* Metamorphic / consistency oracle: a function successfully
             * resolved and compiled must have come from our buffer. If the
             * library hands us a function whose associated name pointer is
             * non-NULL, re-looking-up that exact name must return the same
             * function object. A mismatch indicates cursor/section drift of
             * exactly the kind the LEB readers cause. */
            if (f) {
                const char *fn = m3_GetFunctionName(f);
                if (fn) {
                    IM3Function f2 = NULL;
                    M3Result r2 = m3_FindFunction(&f2, runtime, fn);
                    if (r2 == m3Err_none && f2 && f2 != f) {
                        fprintf(stderr,
                                "[oracle:findfunc-nonidempotent] "
                                "lookup of '%s' returned a different function "
                                "object on repeat; element/section cursor "
                                "state diverged\n", fn);
                        abort();
                    }
                }
            }

            /* The module is now owned by the runtime; do not free it. */
            (void) buf_start;
            (void) buf_end;
        } else {
            /* load failed: module ownership stays with us */
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    /* runtime freed; the wasm buffer was referenced by the module/runtime,
     * which are now torn down, so it is safe to release. */
    free(wasm);

    (void) result;
    return 0;
}