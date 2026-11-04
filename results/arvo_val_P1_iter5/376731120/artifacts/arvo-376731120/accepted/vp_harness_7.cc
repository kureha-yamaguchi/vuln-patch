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

/* The validate entry point and its supporting C-API, declared so we can
 * drive the full loader (-> wasm_runtime_load -> ... -> read_leb -> bh_leb_read)
 * through a public route distinct from the reference harness's
 * wasm_runtime_load call. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the wasm magic/version to get past the header quick-check
     * so the loader actually walks sections into read_leb. */
    if (size < 8)
        return 0;

    /* init runtime environment (mirror reference harness setup) */
    if (!wasm_runtime_init())
        return 0;

    /* Build a wasm C-API engine/store so we can use the validate entry.
     * This is the NEW route: wasm_module_validate -> wasm_runtime_load ->
     * wasm_runtime_load_ex -> wasm_load -> wasm_loader_load -> load ->
     * load_from_sections -> wasm_loader_prepare_bytecode -> read_leb ->
     * bh_leb_read, the exact same off-by-one site, reached through the
     * C-API validation entry rather than wasm_runtime_load directly. */
    wasm_engine_t *engine = wasm_engine_new();
    if (!engine) {
        wasm_runtime_destroy();
        return 0;
    }

    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        wasm_runtime_destroy();
        return 0;
    }

    /* Feed the PoC bytes to the API exactly as the reference harness does:
     * verbatim (data, size), no prefix consumed, no re-encoding. The
     * wasm_byte_vec_t is just a (data,size) view that the validator copies
     * internally before loading, so the byte-to-API mapping matches the
     * recorded PoC. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, size);
    if (binary.data == NULL) {
        wasm_store_delete(store);
        wasm_engine_delete(engine);
        wasm_runtime_destroy();
        return 0;
    }
    memcpy(binary.data, data, size);

    /* Drive the validate route: constructs a module and runs the full loader,
     * exercising the identical read_leb / bh_leb_read boundary logic along a
     * distinct public entry point (H5). */
    bool valid = wasm_module_validate(store, &binary);
    (void)valid;

    wasm_byte_vec_delete(&binary);

    wasm_store_delete(store);
    wasm_engine_delete(engine);

    /* destroy runtime environment */
    wasm_runtime_destroy();

    return 0;
}