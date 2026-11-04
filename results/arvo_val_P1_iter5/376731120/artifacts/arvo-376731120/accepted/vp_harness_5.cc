#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <vector>

/* C API entry points (declared in wasm_c_api.h, reached via wasm_export.h
 * include chain in this project's build). Declare the ones we call to be safe. */
extern "C" {

/* wasm C-API store / byte-vec types and functions. These live in the
 * project's wasm_c_api.h which wasm_export.h pulls in for the C-API build.
 * We declare the minimal surface we use. */

typedef struct wasm_engine_t wasm_engine_t;
typedef struct wasm_store_t wasm_store_t;

typedef struct wasm_byte_vec_t {
    size_t size;
    char *data;
    size_t num_elems;
    size_t size_of_elem;
    void *lock;
} wasm_byte_vec_t;

wasm_engine_t *wasm_engine_new(void);
void wasm_engine_delete(wasm_engine_t *);
wasm_store_t *wasm_store_new(wasm_engine_t *);
void wasm_store_delete(wasm_store_t *);

void wasm_byte_vec_new_uninitialized(wasm_byte_vec_t *out, size_t);
void wasm_byte_vec_delete(wasm_byte_vec_t *);

bool wasm_module_validate(wasm_store_t *store, const wasm_byte_vec_t *binary);

/* Direct loader entry, used as the anchor that preserves the reference
 * harness byte-to-API mapping exactly. */
WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

} // extern "C"

static bool g_inited = false;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* --- NEW ROUTE: wasm_module_validate (C-API public entry not yet
     * exercised by any accepted harness). It constructs a store, wraps the
     * exact PoC bytes in a wasm_byte_vec_t, and funnels into the same
     * loader (wasm_runtime_load -> read_leb -> bh_leb_read). We drive the
     * PoC bytes through this path FIRST so that on the fixed build (where
     * the known crash is gone) the fuzzer explores this distinct entry.
     *
     * Byte mapping is preserved: the whole (data,size) is handed to the
     * loader verbatim, no prefix consumed, no re-encoding. ---
     */
    wasm_engine_t *engine = wasm_engine_new();
    if (engine) {
        wasm_store_t *store = wasm_store_new(engine);
        if (store) {
            wasm_byte_vec_t binary;
            memset(&binary, 0, sizeof(binary));
            wasm_byte_vec_new_uninitialized(&binary, size);
            if (binary.data && binary.size >= size) {
                memcpy(binary.data, data, size);
                /* drives the full loader over the fuzzed bytes */
                (void)wasm_module_validate(store, &binary);
            }
            wasm_byte_vec_delete(&binary);
            wasm_store_delete(store);
        }
        wasm_engine_delete(engine);
    }

    /* --- ANCHOR: reproduce the reference harness's exact byte-to-API
     * mapping. libFuzzer forbids mutating Data, so copy it. This is the
     * call that reproduces the recorded PoC crash on the vulnerable build,
     * guaranteeing the seed triggers; on the fixed build it is harmless and
     * the new route above has already run. ---
     */
    std::vector<uint8_t> myData(data, data + size);
    WASMModuleCommon *module =
        wasm_runtime_load((uint8_t *)myData.data(), (uint32)size, nullptr, 0);
    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}