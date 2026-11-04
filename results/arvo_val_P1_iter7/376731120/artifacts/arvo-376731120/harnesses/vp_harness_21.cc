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

using namespace std;

/*
 * H4 variant: drive the AOT loader (package type Wasm_Module_AoT) through the
 * C-API module constructor wasm_module_new_ex(), using a LoadArgs with
 * wasm_binary_freeable = true. This flips is_load_from_file_buf inside
 * load_from_sections() relative to the default wasm_runtime_load() path, so the
 * same count-vs-body-size trust bug in the AOT section parsers is reached
 * through a different argument configuration than any accepted harness.
 *
 * The fuzzer's first seed (the recorded PoC) is a bytecode module; we still
 * feed its bytes verbatim to the real public API so the PoC remains a valid
 * seed, while prepending an AOT-container scaffold path for the exploration.
 */

/* AOT container constants (public macros from the AOT loader header space). */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" */
#endif

extern "C" wasm_engine_t *
wasm_engine_new();
extern "C" void
wasm_engine_delete(wasm_engine_t *engine);
extern "C" wasm_store_t *
wasm_store_new(wasm_engine_t *engine);
extern "C" void
wasm_store_delete(wasm_store_t *store);

extern "C" wasm_module_t
wasm_module_new_ex(wasm_store_t *store, wasm_byte_vec_t *binary, LoadArgs *args);
extern "C" void
wasm_module_delete(wasm_module_t module);

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* init runtime once */
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }

    /*
     * Build an AOT-container-shaped buffer and splice the fuzz bytes into the
     * section bodies/counts. The library reads the AOT magic+version, then
     * parses a section list via create_sections(). The fuzzer owns:
     *   - the AOT "current version" word (carved from the first 4 bytes, given
     *     the whole 32-bit range so the fuzzer can discover the valid version
     *     that lets it descend into load_from_sections),
     *   - the section type bytes and section_body_size LEBs,
     *   - the per-section body contents and element counts.
     *
     * We do NOT clamp the version or counts to "known good" values: the fuzzer
     * is handed the entire range so it can both find the branch and overshoot
     * the declared body sizes.
     */
    uint32_t version = (uint32_t)data[0];
    if (size >= 4) {
        version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    }

    const uint8_t *payload = data;
    size_t payload_size = size;

    std::vector<uint8_t> aot;
    le32(aot, (uint32_t)AOT_MAGIC_NUMBER);
    le32(aot, version);

    /*
     * Append the raw fuzz payload as the section-list region. create_sections()
     * parses: section_type (1 byte) + section_body_size (uint32) + body. Rather
     * than hand-build a fully valid section (which would constrain the fuzzer),
     * we let the fuzzer's mutations shape these bytes directly. The declared
     * section_body_size can exceed the available bytes -> same trust-the-size
     * root cause in the AOT parser path.
     */
    aot.insert(aot.end(), payload, payload + payload_size);

    /* Route 1 (exploration): C-API constructor with freeable binary, AOT. */
    {
        wasm_engine_t *engine = wasm_engine_new();
        if (engine) {
            wasm_store_t *store = wasm_store_new(engine);
            if (store) {
                wasm_byte_vec_t binary;
                memset(&binary, 0, sizeof(binary));
                binary.size = aot.size();
                binary.data = (char *)aot.data();
                binary.num_elems = aot.size();
                binary.size_of_elem = 1;
                binary.lock = NULL;

                LoadArgs args;
                memset(&args, 0, sizeof(args));
                args.name = (char *)"";
                args.wasm_binary_freeable = true;

                wasm_module_t mod = wasm_module_new_ex(store, &binary, &args);
                if (mod) {
                    wasm_module_delete(mod);
                }
                wasm_store_delete(store);
            }
            wasm_engine_delete(engine);
        }
    }

    /*
     * Anchor: feed the fuzz bytes to the real public loader verbatim (same
     * byte-to-API mapping as the reference harness), so the recorded PoC still
     * triggers the bytecode path. This runs AFTER the new AOT route above so
     * that on the fixed build the new route gets real exploration first.
     */
    {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *module =
            wasm_runtime_load((uint8_t *)raw.data(), (uint32)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    return 0;
}