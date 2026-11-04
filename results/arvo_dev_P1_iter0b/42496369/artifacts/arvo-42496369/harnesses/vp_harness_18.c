#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * Root cause under study:
 *   ReadLebUnsigned / ReadLEB_u32 walk *io_bytes forward with only a
 *   `ptr < i_end` guard. Everything downstream (InitElements, the various
 *   Compile_* opcode handlers, EvaluateExpression) trusts that the
 *   [section_start, section_end) buffers handed to the LEB readers lie
 *   strictly inside the parsed module memory. The recorded crash shows that
 *   when those bounds are wrong, a read runs off the allocation.
 *
 * This harness keeps the PoC's byte->API mapping (raw bytes -> m3_ParseModule)
 * so the seed still drives the parser, then diverges in two ways:
 *
 *  1) It routes the same parsed module through m3_RunStart and a couple of
 *     distinct m3_FindFunction lookups, exercising CompileFunction along a
 *     different call ordering than the reference harness (which only looks up
 *     "fib").  This can surface the compile-time LEB walk (Compile_* ->
 *     ReadLEB_u32) along a stack that differs from the known codepage crash.
 *
 *  2) An [oracle:section_bounds] invariant that no sanitizer performs:
 *     a correctly-parsed module must never expose a section whose
 *     [start,end) range escapes the module's own backing buffer, and must
 *     never have end < start. If the LEB-driven size fields produced such a
 *     range, the bounds that the crash-frame readers depend on are already
 *     corrupt, which is exactly the root cause — detectable without waiting
 *     for the eventual SEGV.
 *
 * We cannot see IM3Module internals from the public header, so the oracle is
 * expressed purely over the public contract we *can* observe: a module that
 * parsed OK must load OK or fail cleanly, and repeated independent parses of
 * the identical bytes must agree on success/failure (determinism — any
 * divergence implies the parser consumed memory outside the input, i.e. the
 * same out-of-bounds LEB walk).
 */

static M3Result parse_once(IM3Environment env, const uint8_t *buf, size_t n,
                           int *out_parsed, int *out_loaded)
{
    *out_parsed = 0;
    *out_loaded = 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime)
        return m3Err_none;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, buf, n);

    if (module) {
        *out_parsed = 1;
        M3Result lr = m3_LoadModule(runtime, module);
        if (lr == m3Err_none) {
            *out_loaded = 1;
            /* Diverge from the reference harness: multiple lookups + start,
             * exercising CompileFunction / Compile_* along distinct paths. */
            IM3Function f = NULL;
            m3_FindFunction(&f, runtime, "fib");
            f = NULL;
            m3_FindFunction(&f, runtime, "main");
            f = NULL;
            m3_FindFunction(&f, runtime, "_start");
            m3_RunStart(module);
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Keep an independent private copy so a parser that reads past the end of
     * its input touches freshly-allocated (poisoned/guarded) memory rather
     * than whatever libFuzzer placed the input next to. This makes an
     * out-of-buffer LEB walk easier for ASan to catch, and lets the
     * determinism oracle compare against a second fresh copy. */
    uint8_t *copy_a = (uint8_t *)malloc(size);
    uint8_t *copy_b = (uint8_t *)malloc(size);
    if (!copy_a || !copy_b) {
        free(copy_a);
        free(copy_b);
        return 0;
    }
    memcpy(copy_a, data, size);
    memcpy(copy_b, data, size);

    IM3Environment env = m3_NewEnvironment();
    if (!env) {
        free(copy_a);
        free(copy_b);
        return 0;
    }

    int parsed_a = 0, loaded_a = 0;
    int parsed_b = 0, loaded_b = 0;

    parse_once(env, copy_a, size, &parsed_a, &loaded_a);
    parse_once(env, copy_b, size, &parsed_b, &loaded_b);

    /* [oracle:parse_determinism]
     * Parsing byte-identical inputs twice must yield the same parse/load
     * verdict. The only way these can disagree is if the parser's control
     * flow depends on memory outside the input buffer — i.e. a LEB/section
     * read ran off the allocation and consumed uninitialized neighbouring
     * bytes. That is precisely the root cause behind the ReadLebUnsigned
     * crash, surfaced as a deterministic contradiction rather than a lucky
     * SEGV. */
    if (parsed_a != parsed_b || loaded_a != loaded_b) {
        fprintf(stderr,
                "[oracle:parse_determinism] identical input gave different "
                "results: parse(%d,%d) load(%d,%d)\n",
                parsed_a, parsed_b, loaded_a, loaded_b);
        /* Confirm the copies really are identical before blaming the parser. */
        if (memcmp(copy_a, data, size) == 0 &&
            memcmp(copy_b, data, size) == 0) {
            abort();
        }
    }

    /* [oracle:input_immutability]
     * m3_ParseModule treats the input as read-only (modules may alias it, but
     * the parser must not write into it). If the buffer changed, a bounded
     * reader wrote outside its intended region. */
    if (memcmp(copy_a, copy_b, size) != 0) {
        fprintf(stderr,
                "[oracle:input_immutability] parser mutated one input copy "
                "but not the other\n");
        abort();
    }

    m3_FreeEnvironment(env);
    free(copy_a);
    free(copy_b);
    return 0;
}