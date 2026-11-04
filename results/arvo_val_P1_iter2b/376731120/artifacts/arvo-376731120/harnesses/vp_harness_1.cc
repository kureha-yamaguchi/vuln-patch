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

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" WASMModuleInstanceCommon *
wasm_runtime_instantiate(WASMModuleCommon *module, uint32 stack_size,
                         uint32 heap_size, char *error_buf,
                         uint32 error_buf_size);

/*
 * Most direct route into touch_pages():
 *   wasm_runtime_init -> wasm_runtime_init_internal -> wasm_runtime_env_init
 *   -> runtime_signal_init -> os_thread_signal_init
 *   -> init_stack_guard_pages -> touch_pages
 *
 * The stack walk in touch_pages() runs on every fresh runtime
 * initialisation of the current thread. To probe the same assumption
 * (that the whole thread stack below the current frame can be touched
 * page by page), we cycle init/destroy so that the signal/guard-page
 * set-up is performed repeatedly. Between the cycles we drive the
 * fuzzed module through load/instantiate. That changes how much stack
 * has been used, and what state is left behind, before the next
 * initialisation.
 */
extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    /* libfuzzer don't allow us to modify the given Data, so we copy the data
     * here */
    std::vector<uint8_t> myData(Data, Data + Size);
    char error_buf[128];

    /* Number of init/destroy cycles derived from input (1..3) */
    unsigned cycles = 1;
    if (Size > 0)
        cycles = 1 + (Data[Size - 1] % 3);

    for (unsigned c = 0; c < cycles; c++) {
        /* init runtime environment: reaches touch_pages */
        if (!wasm_runtime_init())
            return 0;

        /* Re-entrant init: exercises the ref-count path */
        bool second = wasm_runtime_init();

        /* Re-run the per-thread signal init route (also -> runtime_signal_init) */
        (void)wasm_runtime_init_thread_env();

        std::vector<uint8_t> buf(myData);
        memset(error_buf, 0, sizeof(error_buf));
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)buf.data(), (uint32)Size, error_buf, sizeof(error_buf));
        if (module) {
            uint32 stack_size = 8 * 1024;
            uint32 heap_size = 8 * 1024;
            if (Size > 2) {
                stack_size = 1024u * (1 + (Data[Size - 2] % 64));
                heap_size = 1024u * (Data[Size - 3] % 64);
            }
            memset(error_buf, 0, sizeof(error_buf));
            wasm_module_inst_t inst = wasm_runtime_instantiate(
                module, stack_size, heap_size, error_buf, sizeof(error_buf));
            if (inst) {
                wasm_runtime_deinstantiate(inst);
            }
            wasm_runtime_unload(module);
        }

        if (second)
            wasm_runtime_destroy();
        /* destroy runtime environment */
        wasm_runtime_destroy();
    }

    return 0; /* Values other than 0 and -1 are reserved for future use. */
}