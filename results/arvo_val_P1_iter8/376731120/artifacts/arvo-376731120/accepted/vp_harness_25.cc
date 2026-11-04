// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include <cstdint>
#include <cstddef>

/* AOT container constants (stable, from aot format). */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746F6100 /* "\0aot" */
#endif

/* AOT section types used in load_from_sections. */
#define AOT_SEC_TARGET_INFO 0
#define AOT_SEC_INIT_DATA 1
#define AOT_SEC_TEXT 2
#define AOT_SEC_FUNCTION 3
#define AOT_SEC_EXPORT 4
#define AOT_SEC_RELOCATION 5
#define AOT_SEC_CUSTOM 6

/* Public / semi-public entry points we drive. */
extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

/* Helper: append a little-endian u32. */
static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/*
 * Build an AOT container in-memory.
 *
 * The AOT container format (create_sections) is a stream of sections where
 * each section header is:
 *     u32 section_type
 *     u32 section_body_size
 *     <section_body_size bytes of body>
 *
 * The root cause under analysis: load_from_sections sets
 *     buf_end = section_body + section_body_size
 * and hands that to load_function_section (AOT FUNCTION section), whose
 * read_leb reads trust buf_end derived from the container's own size field.
 *
 * To exercise H4, we craft a FUNCTION section whose declared body size is
 * larger than the payload bytes we actually carve from the fuzzer, so the
 * LEB reader can walk past the real allocation end.
 *
 * We let the fuzzer own:
 *   - the function-section body bytes (the LEB fields)
 *   - the declared (possibly over-sized) section body size
 */
static void
build_aot_function_container(const uint8_t *data, size_t size,
                             std::vector<uint8_t> &out)
{
    /* magic + version */
    put_u32(out, (uint32_t)AOT_MAGIC_NUMBER);

    /* version: carve from first 4 bytes so fuzzer can hit AOT_CURRENT_VERSION
     * by mutation; but default to a plausible version so the branch is taken.
     * create_sections will reject a wrong version, which is fine — the fuzzer
     * will converge on the right one since the magic already matches. */
    uint32_t version = 0;
    if (size >= 4) {
        version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    }
    /* Commonly 3 or 4 for current WAMR AOT versions; seed with 4 but let the
     * fuzzer mutate via the carved bytes where present. */
    if (version == 0)
        version = 4;
    put_u32(out, version);

    const uint8_t *p = data;
    size_t rem = size;
    if (rem >= 4) {
        p += 4;
        rem -= 4;
    }

    /*
     * Section 1: TARGET_INFO (must come first per load_from_sections order
     * check). We give it a minimal body carved from the fuzzer; if the
     * fuzzer provides enough, it can shape it into a valid target info.
     */
    {
        size_t tgt_body = rem / 4; /* small slice */
        put_u32(out, AOT_SEC_TARGET_INFO);
        put_u32(out, (uint32_t)tgt_body);
        for (size_t i = 0; i < tgt_body && rem > 0; i++) {
            out.push_back(*p++);
            rem--;
        }
    }

    /*
     * Section 2: FUNCTION section (the H4 target).
     * Carve a declared size that the fuzzer controls, then splice the
     * remaining fuzz bytes as the actual body. We deliberately let the
     * declared size differ from the actual body length: load_from_sections
     * will set buf_end = body + declared_size, which may exceed the real
     * allocation when declared_size > body_len, driving read_leb past the
     * buffer end.
     */
    {
        /* carve a 2-byte declared-size delta so the fuzzer can over-declare */
        uint32_t declared = 0;
        if (rem >= 2) {
            declared = (uint32_t)p[0] | ((uint32_t)p[1] << 8);
            p += 2;
            rem -= 2;
        }

        /* actual body is whatever fuzz bytes remain */
        uint32_t body_len = (uint32_t)rem;

        /* The section header's body_size: use the fuzzer-carved value but
         * default to body_len if carve yielded zero so the section is at
         * least walked. Do NOT clamp to body_len — over-declaring is exactly
         * the condition we want to probe. */
        uint32_t section_body_size = declared ? declared : body_len;

        put_u32(out, AOT_SEC_FUNCTION);
        put_u32(out, section_body_size);

        /* append only the real body bytes (body_len); if section_body_size
         * is larger, the AOT reader was told the body is bigger than what we
         * actually wrote into the container tail, so buf_end runs past it. */
        for (uint32_t i = 0; i < body_len; i++) {
            out.push_back(*p++);
        }
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size < 4)
        return 0;

    /*
     * ANCHOR: feed the raw PoC bytes to wasm_runtime_load_ex the same way the
     * reference harness feeds wasm_runtime_load — same buffer, same size, no
     * re-encoding. This keeps the recorded PoC a valid seed and lets it reach
     * its original interpreter path when the bytes are a WASM module.
     *
     * We use wasm_runtime_load_ex with explicit LoadArgs (a route the
     * reference harness does not take) to open a different public entry.
     */
    try {
        std::vector<uint8_t> anchor(data, data + size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        char err[128];
        err[0] = '\0';
        WASMModuleCommon *m = wasm_runtime_load_ex(
            (uint8 *)anchor.data(), (uint32)anchor.size(), &args, err,
            (uint32)sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    } catch (...) {
        return 0;
    }

    /*
     * EXPLORE (H4): build an AOT container whose FUNCTION section declares a
     * body size independent of the real tail length, then drive it through
     * wasm_runtime_load_ex forcing the AOT branch. This reaches load ->
     * load_from_sections -> load_function_section -> read_leb -> bh_leb_read
     * along the AOT format path (the sibling of the interpreter crash),
     * exercising the same bound-trusting assumption on a different parser.
     */
    try {
        std::vector<uint8_t> container;
        build_aot_function_container(data, size, container);

        if (container.size() >= 4) {
            LoadArgs args;
            memset(&args, 0, sizeof(args));
            args.name = (char *)"";
            args.wasm_binary_freeable = true;
            args.no_resolve = false;

            char err[128];
            err[0] = '\0';
            WASMModuleCommon *m = wasm_runtime_load_ex(
                (uint8 *)container.data(), (uint32)container.size(), &args,
                err, (uint32)sizeof(err));
            if (m) {
                wasm_runtime_unload(m);
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}