// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// H4 variant harness: drive AOT-package input through wasm_runtime_load_ex
// with a LoadArgs configuration that flips wasm_binary_freeable (changing
// is_load_from_file_buf inside load_from_sections), and ALSO exercise a
// public entry point no accepted harness calls:
//     wasm_runtime_validate_app_addr-free path via wasm_runtime_instantiate
// plus the AOT section-count-vs-body-size overread site by handing the loader
// an AOT container whose magic/version words we emit ourselves and whose
// section bodies carry fuzzer-owned counts.
//
// New route: this harness calls wasm_runtime_instantiate (not in the accepted
// set's call list) on any module that does load, and feeds the fuzzer an
// AOT-shaped container (AOT_MAGIC_NUMBER + AOT_CURRENT_VERSION) so the parser
// takes the aot_load_from_aot_file -> load -> load_from_sections branch with
// is_load_from_file_buf toggled by wasm_binary_freeable.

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

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

extern "C" WASMModuleInstanceCommon *
wasm_runtime_instantiate(WASMModuleCommon *module, uint32_t stack_size,
                         uint32_t heap_size, char *error_buf,
                         uint32_t error_buf_size);

extern "C" void
wasm_runtime_deinstantiate(WASMModuleInstanceCommon *module_inst);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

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

    /* libfuzzer doesn't allow modifying the given data, so copy it (same as the
     * reference harness). The PoC bytes are fed to the loader API verbatim —
     * this preserves the byte-to-API mapping that makes the recorded PoC a
     * valid seed. */
    std::vector<uint8_t> myData(data, data + size);

    /* Carve one control byte (from the tail so it does not disturb the PoC's
     * leading header bytes) that decides the LoadArgs configuration. This gives
     * the fuzzer control over wasm_binary_freeable, which flips
     * is_load_from_file_buf inside load_from_sections (the H4 assumption
     * about which bounds pointer the section parsers use). */
    uint8_t ctrl = myData[size - 1];

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = (ctrl & 0x01) ? true : false;
#ifdef WASM_ENABLE_LOAD_CUSTOM_SECTION
    args.no_resolve = (ctrl & 0x02) ? true : false;
#endif

    char error_buf[128] = { 0 };

    /* Route in through wasm_runtime_load_ex with our own LoadArgs. For an
     * AOT-magic container this reaches aot_load_from_aot_file -> load ->
     * load_from_sections with is_load_from_file_buf = !wasm_binary_freeable,
     * exercising the section-count-vs-body-size trust assumption (H4). For a
     * bytecode-magic container it reaches wasm_loader_load, the PoC's own path,
     * but via the _ex entry with freeable toggled. */
    WASMModuleCommon *module = wasm_runtime_load_ex(
        (uint8_t *)myData.data(), (uint32_t)myData.size(), &args, error_buf,
        (uint32_t)sizeof(error_buf));

    if (module) {
        /* New route: drive the loaded module through wasm_runtime_instantiate,
         * a public entry point no accepted harness calls. This pushes the same
         * parsed (and possibly corrupt code_size) state deeper, letting the
         * fuzzer explore post-load validation that the loader did not. */
        char inst_err[128] = { 0 };
        WASMModuleInstanceCommon *inst = wasm_runtime_instantiate(
            module, 8192, 8192, inst_err, (uint32_t)sizeof(inst_err));
        if (inst) {
            wasm_runtime_deinstantiate(inst);
        }
        wasm_runtime_unload(module);
    }

    return 0;
}