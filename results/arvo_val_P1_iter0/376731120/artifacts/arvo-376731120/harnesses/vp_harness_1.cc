// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// Sibling-bug harness for the stack-overflow rooted in touch_pages()
// (core/shared/platform/common/posix/posix_thread.c), reached through
// the runtime signal / stack-guard init path:
//
//   wasm_runtime_init
//     -> wasm_runtime_init_internal
//       -> wasm_runtime_env_init
//         -> runtime_signal_init
//           -> os_thread_signal_init
//             -> init_stack_guard_pages
//               -> touch_pages   (os_alloca loop walks the stack to its
//                                  boundary, i.e. deliberately drives the
//                                  stack toward overflow on every init)
//
// The reference harness calls wasm_runtime_init() exactly once per input.
// The root cause (touch_pages probing the stack guard region during env
// init) is independent of the module bytes: it fires whenever the runtime
// environment is (re-)initialised and the HW-bound-check path runs. So the
// sibling exploration here is the *re-entrant / repeated init* dimension:
//   - wasm_runtime_init  (the direct frame from the crash stack)
//   - wasm_runtime_init_thread_env (the other 'route-in' into
//     runtime_signal_init listed in the reachable set)
//   - repeated init/destroy cycles so the ref-count-gated
//     wasm_runtime_init_internal re-runs env init and re-enters touch_pages
//
// We keep the reference harness's bytes->API mapping intact (raw (data,size)
// passed to wasm_runtime_load via a mutable copy) so the recorded PoC stays
// a valid seed, then diverge by driving the same parsed state through the
// additional init entry points and re-entrant cycles.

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
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" WASMModuleInstanceCommon *
wasm_runtime_instantiate(WASMModuleCommon *module, uint32 stack_size,
                         uint32 heap_size, char *error_buf,
                         uint32 error_buf_size);

/* Thread-env (re-)init: another public route into runtime_signal_init ->
 * os_thread_signal_init -> init_stack_guard_pages -> touch_pages. */
extern "C" bool
wasm_runtime_init_thread_env(void);

extern "C" void
wasm_runtime_destroy_thread_env(void);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* libfuzzer forbids mutating the given Data, so copy it (same as ref). */
    std::vector<uint8_t> myData(data, data + size);

    /* Pick a small, input-driven re-init count. This re-runs the ref-count
     * gated wasm_runtime_init_internal -> wasm_runtime_env_init -> ... ->
     * touch_pages across several environment init/teardown cycles, exercising
     * the stack-guard probing path repeatedly rather than exactly once. */
    unsigned cycles = 1;
    if (size > 0)
        cycles = 1u + (data[0] & 0x3u); /* 1..4 cycles */

    for (unsigned c = 0; c < cycles; ++c) {
        /* Direct crash-frame path: wasm_runtime_init -> ... -> touch_pages. */
        if (!wasm_runtime_init()) {
            /* init failed cleanly; try next cycle (ref count untouched). */
            continue;
        }

        /* Sibling route-in: wasm_runtime_init_thread_env also funnels into
         * runtime_signal_init / os_thread_signal_init on the HW-bound-check
         * build, re-entering the stack-guard touch loop from a second entry
         * point. Guard with destroy to keep per-thread state balanced. */
        if (wasm_runtime_init_thread_env()) {
            wasm_runtime_destroy_thread_env();
        }

        /* Anchor: keep the reference harness's exact bytes->API mapping so the
         * recorded PoC remains a meaningful seed. Raw (data,size) to load. */
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32)myData.size(), nullptr, 0);

        if (module) {
            /* Drive the parsed module a little deeper than the ref harness,
             * which only unloads. Instantiation keeps the runtime env alive
             * and touches more init-dependent state. Sizes are modest to
             * avoid spurious OOM noise. */
            char err[128] = { 0 };
            wasm_module_inst_t inst = wasm_runtime_instantiate(
                module, 8 * 1024, 8 * 1024, err, sizeof(err));
            if (inst) {
                wasm_runtime_deinstantiate(inst);
            }
            wasm_runtime_unload(module);
        }

        /* Tear the runtime down so the next cycle decrements the ref count to
         * zero and forces a fresh wasm_runtime_init_internal (and thus a fresh
         * env init / touch_pages) on the following iteration. */
        wasm_runtime_destroy();
    }

    return 0; /* Values other than 0 and -1 are reserved for future use. */
}