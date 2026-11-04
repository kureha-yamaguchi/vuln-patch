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

/*
 * H1 harness: drive wasm_loader_prepare_bytecode through a second public
 * entry point (wasm_runtime_load_from_sections -> wasm_loader_load_from_sections
 * -> load_from_sections -> wasm_loader_prepare_bytecode) where each section
 * body lives in its OWN exactly-sized heap allocation, so any LEB read that
 * walks past a body's real end (e.g. an over-declared function code_size or a
 * truncated immediate of the last opcode) is caught precisely by ASan.
 * Afterwards, the raw bytes are fed unchanged to wasm_runtime_load exactly as
 * the reference harness does (PoC anchor).
 */

static bool g_inited = false;

static void
init_runtime_once()
{
    if (g_inited)
        return;
    RuntimeInitArgs init_args;
    memset(&init_args, 0, sizeof(init_args));
    init_args.mem_alloc_type = Alloc_With_System_Allocator;
    if (!wasm_runtime_full_init(&init_args)) {
        /* fall back to the simple initialiser */
        wasm_runtime_init();
    }
    g_inited = true;
}

/* decode an unsigned LEB128 u32 in the harness (bounded, never over-reads) */
static bool
harness_read_u32_leb(const uint8_t *p, const uint8_t *end, uint32_t *out,
                     size_t *consumed)
{
    uint64_t result = 0;
    uint32_t shift = 0;
    size_t i = 0;
    while (i < 5) {
        if (p + i >= end)
            return false;
        uint8_t b = p[i];
        result |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        i++;
        if (!(b & 0x80)) {
            *out = (uint32_t)result;
            *consumed = i;
            return true;
        }
    }
    return false;
}

static void
run_sections_route(const uint8_t *data, size_t size)
{
    if (size < 8)
        return;
    /* Only take this route for wasm bytecode dialect inputs. */
    if (!(data[0] == 0x00 && data[1] == 0x61 && data[2] == 0x73
          && data[3] == 0x6d))
        return;

    const uint8_t *p = data + 8;
    const uint8_t *end = data + size;

    std::vector<wasm_section_t *> nodes;
    std::vector<uint8_t *> bodies;

    while (p < end && nodes.size() < 64) {
        uint8_t id = *p++;
        uint32_t sec_size = 0;
        size_t used = 0;
        if (!harness_read_u32_leb(p, end, &sec_size, &used))
            break;
        p += used;
        size_t remain = (size_t)(end - p);
        size_t len = sec_size;
        /* never let the harness itself claim more than exists: the body
           buffer is exactly what the input provides */
        if (len > remain)
            len = remain;

        uint8_t *body = (uint8_t *)malloc(len ? len : 1);
        if (!body)
            break;
        if (len)
            memcpy(body, p, len);
        p += len;

        wasm_section_t *sec = (wasm_section_t *)calloc(1, sizeof(wasm_section_t));
        if (!sec) {
            free(body);
            break;
        }
        sec->next = NULL;
        sec->section_type = (int)id;
        sec->section_body = body;
        sec->section_body_size = (uint32_t)len;

        if (!nodes.empty())
            nodes.back()->next = sec;
        nodes.push_back(sec);
        bodies.push_back(body);
    }

    if (!nodes.empty()) {
        char error_buf[128] = { 0 };
        wasm_module_t module = wasm_runtime_load_from_sections(
            nodes.front(), false, error_buf, sizeof(error_buf));
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    for (size_t i = 0; i < nodes.size(); i++)
        free(nodes[i]);
    for (size_t i = 0; i < bodies.size(); i++)
        free(bodies[i]);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    init_runtime_once();

    /* 1) new route: section-list loader with exact-size per-section buffers */
    run_sections_route(Data, Size);

    /* 2) anchored route: same mapping as the reference harness */
    std::vector<uint8_t> myData(Data, Data + Size);
    char error_buf[128] = { 0 };
    wasm_module_t module = wasm_runtime_load((uint8_t *)myData.data(),
                                             (uint32_t)Size, error_buf,
                                             sizeof(error_buf));
    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}