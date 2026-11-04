#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define FATAL(...) __builtin_trap()

/*
 * H2: CompileFunction.
 *
 * Root cause: ReadLebUnsigned trusts the (io_bytes, i_end) pair handed to it.
 * CompileFunction's very first act inside its _try block is
 *     ReadLEB_u32 (&size, &o->wasm, o->wasmEnd);
 * where o->wasm / o->wasmEnd are copied verbatim from
 * io_function->wasm / io_function->wasmEnd, which were computed during the
 * parse phase from the code section's size/length fields. If those bounds were
 * computed inconsistently (zero-length body, inverted range, or a body whose
 * declared end runs past the real buffer), the unbounded `ptr < i_end` loop in
 * ReadLebUnsigned reads through an invalid pointer.
 *
 * The reference harness only ever compiles the function named "fib". That name
 * essentially never matches what the fuzzer produces, so CompileFunction is
 * almost never entered via lookup. To probe this site along a path the fix did
 * not harden, we:
 *   - parse+load the fuzzed module exactly as the reference harness does
 *     (same bytes-to-API mapping, so the recorded PoC remains a valid seed);
 *   - then drive m3_FindFunction with MANY candidate export names carved from
 *     the fuzz input, so that *whatever* function the module actually exports
 *     gets compiled -> CompileFunction -> ReadLEB_u32 on its parsed body range.
 *
 * This hands libFuzzer control over both the module's exported-name table and
 * the per-function body size/bounds fields, exercising CompileFunction's
 * trust in io_function->wasm/wasmEnd rather than re-finding the element-section
 * PoC site.
 */

static void try_find(IM3Runtime runtime, const char *name)
{
    IM3Function f = NULL;
    /* m3_FindFunction -> CompileFunction on match; result ignored on purpose. */
    (void) m3_FindFunction (&f, runtime, name);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment (env);
        return 0;
    }

    /* Same bytes-to-API mapping as the reference harness: whole buffer -> module. */
    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, data, size);

    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /*
             * Primary anchor: the name the reference harness uses. Keeps the
             * recorded PoC's downstream behaviour reachable.
             */
            try_find (runtime, "fib");

            /*
             * Explore: carve several candidate export names from the fuzz
             * input and attempt to compile each. Any that matches a real
             * exported function reaches CompileFunction with that function's
             * parsed body range -> the H2 site.
             *
             * Layout: first byte selects how many names we probe; remaining
             * bytes are sliced into NUL-terminated name candidates.
             */
            unsigned nNames = (unsigned)(data[0] & 0x0f) + 1;   /* 1..16 */

            size_t pos = 1;
            for (unsigned n = 0; n < nNames && pos < size; ++n) {
                /* length byte for this candidate name */
                size_t avail = size - pos;
                unsigned want = (unsigned)(data[pos % size] & 0x1f); /* 0..31 */
                pos += 1;
                if (pos >= size)
                    break;
                avail = size - pos;

                size_t len = want;
                if (len > avail)
                    len = avail;

                char *name = (char *) malloc (len + 1);
                if (!name)
                    break;
                memcpy (name, data + pos, len);
                name[len] = '\0';
                pos += len;

                try_find (runtime, name);
                free (name);
            }

            /*
             * A few fixed common export names, in case the fuzzed module
             * exports something conventional that our carved names miss.
             * Each triggers CompileFunction only on an exact match.
             */
            try_find (runtime, "main");
            try_find (runtime, "start");
            try_find (runtime, "_start");
            try_find (runtime, "test");
            try_find (runtime, "f");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
    m3_FreeEnvironment (env);

    return 0;
}