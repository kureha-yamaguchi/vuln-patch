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

#include "wasm_c_api.h"

using namespace std;

/* Public loader entry already used by the reference harness. */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/*
 * H1: wasm_loader_prepare_bytecode.
 *
 * Route taken here:
 *   1) ANCHOR: feed (data,size) to wasm_runtime_load exactly like the
 *      reference harness (same vector copy, no length prefix, no re-encoding),
 *      so the recorded PoC still drives the interpreter loader straight into
 *      wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read.
 *   2) NEW ROUTE: drive the SAME bytes through the C-API validation path
 *      (wasm_engine_new / wasm_store_new / wasm_module_validate). This reaches
 *      load()/load_from_sections()/wasm_loader_prepare_bytecode via a public
 *      entry point that no accepted harness exercises (wasm_module_validate
 *      with a real engine/store), opening a distinct call order into the
 *      region. This path properly builds sections through create_sections,
 *      so it does not misuse the section-list API.
 *   3) ORACLE: a correct loader and a correct validator must agree on whether
 *      a binary is a parseable module. If wasm_runtime_load succeeds but
 *      wasm_module_validate rejects the identical bytes (or vice versa), the
 *      two code paths disagree about the same assumption and we flag it.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    /* The library may reject/throw inside; mirror the reference harness's
     * tolerance by catching everything that escapes. A real sanitizer fault
     * inside the library will still abort the process (that is the finding). */

    /* ---- ANCHOR: exact byte-to-API mapping of the reference harness ---- */
    bool load_ok = false;
    {
        wasm_runtime_init();

        std::vector<uint8_t> myData(data, data + size);
        try {
            wasm_module_t module = wasm_runtime_load(
                (uint8_t *)myData.data(), (uint32)size, nullptr, 0);
            if (module) {
                load_ok = true;
                wasm_runtime_unload((WASMModuleCommon *)module);
            }
        }
        catch (...) {
            wasm_runtime_destroy();
            return 0;
        }

        wasm_runtime_destroy();
    }

    /* ---- NEW ROUTE: validation path via the C API ---- */
    bool validate_ok = false;
    {
        wasm_engine_t *engine = nullptr;
        wasm_store_t *store = nullptr;

        try {
            engine = wasm_engine_new();
            if (!engine) {
                return 0;
            }
            store = wasm_store_new(engine);
            if (!store) {
                wasm_engine_delete(engine);
                return 0;
            }

            wasm_byte_vec_t binary;
            memset(&binary, 0, sizeof(binary));
            wasm_byte_vec_new_uninitialized(&binary, size);
            if (binary.data) {
                memcpy(binary.data, data, size);
                validate_ok = wasm_module_validate(store, &binary);
                wasm_byte_vec_delete(&binary);
            }

            wasm_store_delete(store);
            store = nullptr;
            wasm_engine_delete(engine);
            engine = nullptr;
        }
        catch (...) {
            if (store) {
                try { wasm_store_delete(store); } catch (...) {}
            }
            if (engine) {
                try { wasm_engine_delete(engine); } catch (...) {}
            }
            return 0;
        }
    }

    /* ---- ORACLE: load and validate must agree on parseability ---- */
    /* Both consume identical bytes and both run the full WASM loader, so a
     * module that loads must validate and a module that validates must load.
     * A disagreement means one path accepted/rejected a binary the other did
     * not -- exactly the kind of inconsistency a symptom-only fix can leave
     * behind at the LEB-bound assumption. */
    if (load_ok != validate_ok) {
        fprintf(stderr,
                "[oracle:load_vs_validate] disagreement: "
                "wasm_runtime_load=%d wasm_module_validate=%d\n",
                (int)load_ok, (int)validate_ok);
        std::abort();
    }

    return 0;
}