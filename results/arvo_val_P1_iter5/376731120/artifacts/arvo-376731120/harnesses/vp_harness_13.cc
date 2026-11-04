// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// H4 harness: drive the AOT top-level loader `load()` (core/iwasm/aot/aot_loader.c)
// via the public C-API `wasm_module_new_ex` -> aot_load_from_aot_file -> load,
// feeding an AOT container whose header/section LEB-equivalent fields terminate
// exactly at buf_end. This exercises the same "one byte past end permitted"
// bound-check pattern in the AOT read helpers / bh_leb_read, along a public
// entry point (wasm_module_new_ex) and loader frame (AOT load) that the
// bytecode-path harnesses do not touch.

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

/* AOT magic number as emitted by the AOT producer: "\0aot" little-endian. */
static const uint8_t AOT_MAGIC[4] = { 0x00, 0x61, 0x6f, 0x74 };

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* One-time runtime init. */
    static bool inited = false;
    static wasm_engine_t *engine = nullptr;
    static wasm_store_t *store = nullptr;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        engine = wasm_engine_new();
        if (!engine)
            return 0;
        store = wasm_store_new(engine);
        if (!store)
            return 0;
        inited = true;
    }
    if (!store)
        return 0;

    /* Need at least a few bytes to carve a version field. */
    if (size < 8)
        return 0;

    /*
     * Build an AOT container in-harness:
     *   bytes [0..3]  : fixed AOT magic -> makes wasm_runtime_load take the AoT branch
     *   bytes [4..7]  : version word, carved from the fuzz input so libFuzzer can
     *                   both hit AOT_CURRENT_VERSION (letting load() continue into
     *                   create_sections / load_from_sections where the LEB-equivalent
     *                   readers run against section bodies that may end exactly at
     *                   buf_end) and vary it freely.
     *   bytes [8..]   : raw fuzz payload spliced in as the section stream. Truncation
     *                   here is intentional: the section-size / count fields can
     *                   terminate at the very end of the buffer, which is the
     *                   controlling condition for the off-by-one over-read.
     *
     * We do NOT clamp the version into a safe value; the whole range is handed to
     * the fuzzer. The magic is fixed because it only selects the dialect.
     */
    std::vector<uint8_t> buf;
    buf.reserve(size);
    buf.insert(buf.end(), AOT_MAGIC, AOT_MAGIC + 4);

    /* version word carved from the fuzz bytes (4..7) */
    buf.push_back(data[4]);
    buf.push_back(data[5]);
    buf.push_back(data[6]);
    buf.push_back(data[7]);

    /* remainder of the fuzz input becomes the AOT section stream */
    if (size > 8)
        buf.insert(buf.end(), data + 8, data + size);

    /*
     * Route in through the wasm C-API public entry wasm_module_new_ex, which
     * funnels (via wasm_runtime_load_ex -> aot_load_from_aot_file -> load) into
     * the AOT top-level loader. This is a distinct public entry from the plain
     * wasm_runtime_load used by the bytecode harnesses.
     *
     * wasm_byte_vec_new copies the data; the library owns the copy and we release
     * it with wasm_byte_vec_delete after use.
     */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new(&binary, buf.size(), (const wasm_byte_t *)buf.data());

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = false;

    wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);

    wasm_byte_vec_delete(&binary);

    if (module) {
        wasm_module_delete(module);
    }

    return 0;
}