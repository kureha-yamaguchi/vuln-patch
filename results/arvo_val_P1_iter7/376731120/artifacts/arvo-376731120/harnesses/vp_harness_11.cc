#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include "wasm_c_api.h"

/* C-API entry point we are routing through (not called by any accepted harness).
 * Declared in wasm_c_api.h, but declare defensively to be safe about linkage. */
extern "C" wasm_module_t *
wasm_module_new_ex(wasm_store_t *store, wasm_byte_vec_t *binary, LoadArgs *args);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a wasm magic/version header to make the loader take the
     * bytecode branch; bail early otherwise. */
    if (size < 8)
        return 0;

    /* Carve one control byte from the END of the input so we do NOT disturb the
     * leading wasm header bytes that the PoC relies on. This drives the
     * wasm_binary_freeable flag, which flips is_load_from_file_buf inside
     * wasm_runtime_load_ex -> load, changing which bounds pointer the parser
     * trusts (the H8 angle on the same root cause). Give the fuzzer the whole
     * range of that field. */
    uint8_t ctrl = data[size - 1];
    bool freeable = (ctrl & 0x01) != 0;

    /* Engine / store construction (new route: C-API object graph). */
    wasm_engine_t *engine = wasm_engine_new();
    if (!engine)
        return 0;

    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        return 0;
    }

    /* Build the module binary container in-harness. Same bytes-to-API mapping
     * as the PoC: the fuzzer owns the entire module body; we do not re-encode.
     * wasm_module_new_ex consumes a wasm_byte_vec_t, so copy the fuzz bytes into
     * one (libFuzzer forbids mutating the input buffer). */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, size);
    if (binary.data) {
        memcpy(binary.data, data, size);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = const_cast<char *>("");
        /* Controlling field carved from the fuzz input, unclamped. */
        args.wasm_binary_freeable = freeable;
        args.no_resolve = false;

        /* Drive the same parsed state into the region through a distinct public
         * entry point. This runs wasm_runtime_load_ex -> wasm_load ->
         * wasm_loader_load -> load -> load_from_sections ->
         * wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read. */
        wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);

        if (module) {
            wasm_module_delete(module);
        }

        /* wasm_module_new_ex copies the binary into module ownership only when
         * not freeable; it is safe for us to release our own vector either way
         * because wasm_byte_vec_new_uninitialized gave us our own allocation. */
        wasm_byte_vec_delete(&binary);
    }

    wasm_store_delete(store);
    wasm_engine_delete(engine);

    return 0;
}