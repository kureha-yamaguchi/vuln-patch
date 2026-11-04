// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// Sibling-bug harness for the bh_leb_read off-by-one over-read (H6).
// Route-in: wasm C-API  wasm_module_new_ex(store, &binary, &args)
//           -> wasm_runtime_load_ex -> wasm_load -> read_leb -> bh_leb_read
// This is a DIFFERENT public entry point than wasm_runtime_load /
// wasm_module_validate (which the accepted set already uses): it drives the
// fuzzed bytes through the wasm_module_new_ex path, which sets
// wasm_binary_freeable / load args differently and may be hardened
// independently of the loader-only fix.

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include "wasm_c_api.h"

using namespace std;

/* Declarations for the C-API route-in we exercise; these live in
 * wasm_c_api.h but we forward-declare the specific entry to be safe about
 * the LoadArgs type visibility from wasm_export.h. */
extern "C" wasm_module_t *
wasm_module_new_ex(wasm_store_t *store, wasm_byte_vec_t *binary,
                   LoadArgs *args);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The wasm magic+version is 8 bytes; shorter inputs cannot reach the
     * loader, so bail early to keep the harness fast. */
    if (size < 8)
        return 0;

    /* One-time engine/runtime init. wasm_engine_new initialises the runtime
     * internally for the C-API. */
    static wasm_engine_t *engine = nullptr;
    if (!engine) {
        engine = wasm_engine_new();
        if (!engine)
            return 0;
    }

    /* Per-input store. */
    wasm_store_t *store = wasm_store_new(engine);
    if (!store)
        return 0;

    /* Build the wasm_byte_vec_t container WITHOUT re-encoding the fuzz bytes.
     * wasm_byte_vec_new copies the data into a library-owned buffer, so the
     * continuation-bit-at-buf_end condition is preserved exactly as the
     * fuzzer produced it. We do NOT splice a synthetic header on top of the
     * bytes: the PoC already carries the magic/version, and the fuzzer's
     * mutations keep that prefix stable as long as this harness feeds the
     * whole (data,size) range straight through. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, size);
    if (!binary.data) {
        wasm_store_delete(store);
        return 0;
    }
    memcpy(binary.data, data, size);

    /* Carve the load-arg controls from the fuzz bytes themselves so the
     * fuzzer can flip the freeable/no_resolve flags that distinguish this
     * entry point's behaviour from wasm_runtime_load's.  We do not clamp
     * them to "safe" values. */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = const_cast<char *>("");
    /* wasm_binary_freeable and no_resolve are the two bits the C-API route
     * sets differently; let the last two fuzz bytes drive them. */
    args.wasm_binary_freeable = (data[size - 1] & 0x01) != 0;
    args.no_resolve = (data[size - 2] & 0x01) != 0;

    /* Drive the fuzzed bytes through the alternate public entry.  On the
     * vulnerable build this reaches read_leb -> bh_leb_read along the
     * wasm_module_new_ex caller chain, which the loader-only fix may not
     * cover.  On the fixed build the whole harness runs and the fuzzer keeps
     * exploring this route. */
    wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);

    if (module) {
        wasm_module_delete(module);
    }

    /* binary was copied by the library into its own container; we own the
     * container and must release it. */
    wasm_byte_vec_delete(&binary);

    wasm_store_delete(store);

    /* Intentionally leave the engine alive (static) for reuse across inputs. */
    return 0;
}