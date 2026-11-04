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
 * Root-cause probe for the stack-overflow in touch_pages / init_stack_guard_pages,
 * reached through runtime_signal_init -> os_thread_signal_init during
 * wasm_runtime_env_init (triggered by wasm_runtime_init()).
 *
 * The vulnerable region is only entered during runtime initialisation
 * (OS_ENABLE_HW_BOUND_CHECK path) and when thread signal handling is set up.
 * touch_pages() walks the stack with os_alloca() in a loop; if the computed
 * stack boundary / page accounting is wrong, it recurses/allocas off the end
 * of the stack -> stack-overflow.
 *
 * The reference harness does exactly one init/load/destroy cycle. To probe
 * SIBLING ways of re-entering the same init path, we:
 *   - keep the PoC bytes-to-API mapping (raw (data,size) -> wasm_runtime_load),
 *   - vary the init/thread-env entry points used (wasm_runtime_init,
 *     wasm_runtime_init_thread_env, full-init via RuntimeInitArgs),
 *   - exercise repeated / re-entrant init and per-thread env init, which drive
 *     runtime_signal_init / os_thread_signal_init and thus touch_pages again
 *     along paths the generic harness never takes.
 *
 * We must not re-implement any API; everything below is a real public call.
 */

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* Public per-thread env init -> also calls runtime_signal_init on supported
 * platforms, i.e. a sibling route into os_thread_signal_init / touch_pages. */
extern "C" bool
wasm_runtime_init_thread_env(void);

extern "C" void
wasm_runtime_destroy_thread_env(void);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Select an init strategy from the first byte, remainder is the wasm
     * payload passed VERBATIM to wasm_runtime_load (matches PoC mapping). */
    uint8_t mode = 0;
    const uint8_t *payload = data;
    size_t payload_size = size;

    if (size >= 1) {
        mode = data[0];
        /* Keep the full buffer as the module when the whole thing already
         * looks like a wasm module (preserves the recorded PoC: its first
         * bytes are the magic "\0asm"). Otherwise peel one selector byte. */
        if (!(size >= 4 && data[0] == 0x00 && data[1] == 0x61
              && data[2] == 0x73 && data[3] == 0x6d)) {
            payload = data + 1;
            payload_size = size - 1;
        }
    }

    /* libfuzzer forbids mutating Data; copy it. */
    std::vector<uint8_t> myData(payload, payload + payload_size);

    switch (mode % 4) {
        case 0: {
            /* Direct path mirroring the original PoC: plain init. */
            if (!wasm_runtime_init())
                return 0;
            break;
        }
        case 1: {
            /* Full init with explicit args -> wasm_runtime_full_init_internal
             * -> wasm_runtime_env_init -> runtime_signal_init. A distinct
             * entry into the same guarded region. */
            RuntimeInitArgs init_args;
            memset(&init_args, 0, sizeof(RuntimeInitArgs));
            init_args.mem_alloc_type = Alloc_With_System_Allocator;
            if (!wasm_runtime_full_init(&init_args))
                return 0;
            break;
        }
        case 2: {
            /* Re-entrant init: call init twice to exercise the ref-count
             * guarded path (runtime_ref_count), then the per-thread env init
             * which independently reaches runtime_signal_init / touch_pages. */
            if (!wasm_runtime_init())
                return 0;
            wasm_runtime_init(); /* ref-count bump, should be harmless */
            wasm_runtime_init_thread_env();
            wasm_runtime_destroy_thread_env();
            break;
        }
        default: {
            /* Thread-env first, then full init: push the signal-init path
             * through the per-thread entry before the global one. */
            if (!wasm_runtime_init())
                return 0;
            if (wasm_runtime_init_thread_env())
                wasm_runtime_destroy_thread_env();
            break;
        }
    }

    /* Now drive the parsed state: load the (possibly mutated) module. */
    char error_buf[128];
    error_buf[0] = '\0';
    wasm_module_t module = wasm_runtime_load(
        (uint8_t *)myData.data(), (uint32)myData.size(), error_buf,
        sizeof(error_buf));

    if (module) {
        /* Instantiate too: wasm_runtime_instantiate on some configs also
         * exercises per-module stack bound setup. Small sizes to stay cheap. */
        char inst_err[128];
        inst_err[0] = '\0';
        wasm_module_inst_t inst =
            wasm_runtime_instantiate(module, 8192, 8192, inst_err,
                                     sizeof(inst_err));
        if (inst) {
            wasm_runtime_deinstantiate(inst);
        }
        wasm_runtime_unload(module);
    }

    wasm_runtime_destroy();
    return 0;
}