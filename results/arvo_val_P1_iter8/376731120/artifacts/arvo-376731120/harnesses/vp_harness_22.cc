// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// Sibling-bug harness H4: AOT FUNCTION section with an over-declared size.
//
// Route-in difference from the accepted set:
//   We drive the input through the AOT loader via wasm_runtime_full_init()
//   (new public entry point for this set) and then use wasm_runtime_load_ex()
//   with a LoadArgs that sets wasm_binary_freeable=true (the file-buf-freeable
//   path, which flips is_load_from_file_buf and the try_merge_data_and_text
//   branch in load_from_sections) — a mode no accepted harness exercises.
//
// We build an AOT container in-harness: magic + version + a TARGET_INFO
// section (so load_from_sections accepts section order) followed by a
// FUNCTION section whose declared section_body_size is carved from the
// fuzz bytes. That inflated size makes buf_end in load_function_section
// extend past the real allocation, so the per-function LEB reads
// (read_leb -> bh_leb_read) walk off the buffer — the same root cause as
// the PoC, reached in the AOT FUNCTION section instead of the interpreter.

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

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

/* AOT constants, mirrored from the loader (stable binary format values). */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif

#define AOT_SEC_TARGET_INFO 0
#define AOT_SEC_FUNCTION    4

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

static bool g_inited = false;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        RuntimeInitArgs init_args;
        memset(&init_args, 0, sizeof(init_args));
        init_args.mem_alloc_type = Alloc_With_System_Allocator;
        if (!wasm_runtime_full_init(&init_args)) {
            /* Fall back to plain init so we still run. */
            if (!wasm_runtime_init())
                return 0;
        }
        g_inited = true;
    }

    /* Need at least: a package-type byte seed + section sizing fields. */
    if (size < 8)
        return 0;

    /* Carve controlling fields from the fuzz bytes:
     *   version      : taken from the first 4 bytes (fuzzer may hit the
     *                  real AOT_CURRENT_VERSION and proceed deeper).
     *   func_sec_size: the DECLARED FUNCTION section body size (uncapped,
     *                  this is the over-declared length that drives the bug).
     */
    uint32_t version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                       | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t func_sec_size = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                             | ((uint32_t)data[6] << 16)
                             | ((uint32_t)data[7] << 24);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    std::vector<uint8_t> aot;
    aot.reserve(payload_len + 64);

    /* AOT header: magic + version. */
    put_u32(aot, (uint32_t)AOT_MAGIC_NUMBER);
    put_u32(aot, version);

    /* --- Section 1: TARGET_INFO (required to be first) ---
     * Section layout in AOT container: u32 section_type, u32 section_size,
     * then section_body of section_size bytes.
     * We give a small, mostly-fuzzer-owned target info body so the loader
     * reaches it but the real section-order gate is satisfied. */
    {
        /* Build a minimal target-info body from the first slice of payload. */
        size_t ti_take = payload_len / 2;
        put_u32(aot, (uint32_t)AOT_SEC_TARGET_INFO);
        put_u32(aot, (uint32_t)ti_take);
        for (size_t i = 0; i < ti_take; i++)
            aot.push_back(payload[i]);
    }

    /* --- Section 2: FUNCTION ---
     * The DECLARED section_size (func_sec_size) is taken straight from the
     * fuzz bytes and NOT clamped to the real body length.  When it exceeds
     * the remaining allocation, load_function_section's buf_end runs past
     * the true buffer end and its per-function LEB reads overflow. */
    {
        size_t fn_off = payload_len / 2;
        size_t fn_avail = payload_len - fn_off;

        put_u32(aot, (uint32_t)AOT_SEC_FUNCTION);
        put_u32(aot, func_sec_size); /* over-declared on purpose */

        /* Append only the real bytes we have; the declared size above lies. */
        for (size_t i = 0; i < fn_avail; i++)
            aot.push_back(payload[fn_off + i]);
    }

    /* libFuzzer forbids mutating Data; work on our own copy (aot already is). */
    char error_buf[256];
    error_buf[0] = '\0';

    /* Primary route: AOT via the freeable-file-buf path (distinct mode). */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = true; /* exercise is_load_from_file_buf branch */

    WASMModuleCommon *module = nullptr;
    try {
        module = wasm_runtime_load_ex((uint8_t *)aot.data(),
                                      (uint32_t)aot.size(), &args, error_buf,
                                      (uint32_t)sizeof(error_buf));
    } catch (...) {
        return 0;
    }

    if (module) {
        try {
            wasm_runtime_unload(module);
        } catch (...) {
            return 0;
        }
    }

    return 0;
}