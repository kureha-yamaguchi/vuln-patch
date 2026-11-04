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

/* AOT container constants: these are the on-disk magic/version that make
 * wasm_runtime_load dispatch into the AOT loader (get_package_type ->
 * Wasm_Module_AoT -> aot_load_from_aot_file -> load -> load_from_sections).
 * The first 4 bytes of an AOT file are "\0aot" and the next 4 are the
 * current AOT binary version. We don't have AOT_CURRENT_VERSION visible, so
 * we let the fuzzer own the version word: on the vulnerable build this still
 * drives execution down the AOT create_sections / read helpers that share the
 * off-by-one bound logic, and the version check in load() is reachable.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* init runtime once */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init()) {
            return 0;
        }
        inited = true;
    }

    /* Need at least a byte to steer; keep per-input work small. */
    if (size < 1) {
        return 0;
    }

    /* Carve: first byte selects version word bytes we splice in. The rest of
     * the fuzz input is the AOT section stream whose LEB fields may end exactly
     * at buf_end, exercising the H4 route (load -> load_from_sections readers).
     */
    uint8_t ver_sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    /* Build an AOT container in the harness:
     *   [0..3]  AOT magic "\0aot"
     *   [4..7]  version word (fuzzer-controlled via ver_sel + payload head)
     *   [8..]   fuzzed section stream (spliced raw, no re-encoding)
     *
     * We deliberately do NOT clamp the version or the section bytes to "safe"
     * values: the fuzzer owns them so it can drive the AOT read helpers to a
     * field that terminates exactly at buf_end.
     */
    std::vector<uint8_t> buf;
    buf.reserve(8 + payload_size);

    /* AOT magic number bytes: '\0' 'a' 'o' 't' */
    buf.push_back(0x00);
    buf.push_back(0x61); /* 'a' */
    buf.push_back(0x6f); /* 'o' */
    buf.push_back(0x74); /* 't' */

    /* version word: let the fuzzer vary it. Use ver_sel plus up to 3 payload
     * bytes so mutations can reach the accepted AOT_CURRENT_VERSION and go
     * deeper into create_sections / load_from_sections. */
    uint8_t v0 = ver_sel;
    uint8_t v1 = (payload_size > 0) ? payload[0] : 0x00;
    uint8_t v2 = (payload_size > 1) ? payload[1] : 0x00;
    uint8_t v3 = (payload_size > 2) ? payload[2] : 0x00;
    buf.push_back(v0);
    buf.push_back(v1);
    buf.push_back(v2);
    buf.push_back(v3);

    /* Splice the remaining fuzz bytes as the AOT section stream. These feed
     * create_sections and the per-section LEB/uint readers, where a field that
     * ends exactly at buf_end hits the shared one-past-end bound. */
    if (payload_size > 0) {
        buf.insert(buf.end(), payload, payload + payload_size);
    }

    /* Route A: AOT container through the real public entry. This is the H4
     * route (load/load_from_sections for an AOT module). */
    {
        std::vector<uint8_t> aotData(buf.begin(), buf.end());
        char err[128];
        err[0] = '\0';
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)aotData.data(), (uint32_t)aotData.size(), err,
            (uint32_t)sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /* Route B: feed the raw fuzz bytes unmodified through the same public
     * entry. This preserves the recorded PoC's exact bytes-to-API mapping so
     * the seeded bytecode PoC still reaches the anchored read_leb site, while
     * Route A above opens the distinct AOT route first. */
    {
        std::vector<uint8_t> rawData(data, data + size);
        char err[128];
        err[0] = '\0';
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)rawData.data(), (uint32_t)size, err,
            (uint32_t)sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    return 0;
}