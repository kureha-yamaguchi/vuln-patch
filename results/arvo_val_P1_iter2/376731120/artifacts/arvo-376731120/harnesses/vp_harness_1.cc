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

/*
 * Direct route into the runtime-initialisation region:
 *   wasm_runtime_init -> wasm_runtime_init_internal -> wasm_runtime_env_init
 *     -> runtime_signal_init -> os_thread_signal_init
 *     -> init_stack_guard_pages -> touch_pages
 *
 * The bytes-to-API mapping is the same as the reference harness: the whole
 * input is copied into a vector and handed to wasm_runtime_load unchanged.
 *
 * Beyond the reference harness, this target also exercises:
 *   - re-entrant / ref-counted init (wasm_runtime_init called twice),
 *   - the per-thread signal environment route-in
 *     (wasm_runtime_init_thread_env / wasm_runtime_destroy_thread_env),
 *   - a load with an error buffer, then a second load of the same bytes
 *     while the runtime is still alive.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    /* libfuzzer doesn't allow us to modify the given Data, so copy it */
    std::vector<uint8_t> myData(Data, Data + Size);

    /* init runtime environment: first call reaches touch_pages */
    if (!wasm_runtime_init()) {
        return 0;
    }

    /* re-entrant init: exercises the ref-count path around init_internal */
    bool second_init = wasm_runtime_init();

    /* route-in through the thread-env path, which also calls
       runtime_signal_init on this thread */
    bool thread_env = wasm_runtime_init_thread_env();

    char error_buf[128] = { 0 };
    wasm_module_t module = wasm_runtime_load(
        (uint8_t *)myData.data(), (uint32_t)Size, error_buf, sizeof(error_buf));
    if (module) {
        wasm_runtime_unload(module);

        /* reload from a fresh copy (loader may modify the buffer) */
        std::vector<uint8_t> again(Data, Data + Size);
        char error_buf2[128] = { 0 };
        wasm_module_t module2 = wasm_runtime_load(
            (uint8_t *)again.data(), (uint32_t)Size, error_buf2,
            sizeof(error_buf2));
        if (module2) {
            wasm_runtime_unload(module2);
        }
    }

    if (thread_env) {
        wasm_runtime_destroy_thread_env();
    }

    if (second_init) {
        wasm_runtime_destroy();
    }

    /* destroy runtime environment: ref count drops to zero, so the next
       iteration goes through the full init path (and touch_pages) again */
    wasm_runtime_destroy();

    return 0;
}