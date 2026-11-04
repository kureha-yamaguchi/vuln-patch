#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"

/*
 * H8: drive the recorded PoC (and its mutations) through the wasm C-API
 * module constructor wasm_module_new_ex, which calls wasm_runtime_load_ex
 * with a LoadArgs carrying wasm_binary_freeable. This flips
 * is_load_from_file_buf inside load_from_sections and changes which bounds
 * pointer the parser trusts for the per-function body size. The same
 * unchecked func->code_size -> p_end -> read_leb/bh_leb_read overread may be
 * reachable through this arg configuration, which the generic
 * wasm_runtime_load target does not exercise.
 *
 * New route functions called here that no accepted harness combination drives
 * through this configuration: wasm_module_new_ex with an explicit LoadArgs
 * setting wasm_binary_freeable = true (the accepted set calls
 * wasm_module_new_ex, but the interesting bit is forcing the freeable branch).
 *
 * We anchor on the PoC's bytes-to-API mapping: the whole (data,size) buffer is
 * the wasm module binary, spliced into a wasm_byte_vec_t, no re-encoding.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The loader requires at least the magic+version to take the bytecode
     * branch; bail early otherwise so we stay fast. */
    if (size < 8)
        return 0;

    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* Build engine + store fresh per input (cheap, keeps state clean). */
    wasm_engine_t *engine = wasm_engine_new();
    if (!engine)
        return 0;

    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        return 0;
    }

    /* Carve the module binary: the entire fuzz buffer IS the module, matching
     * the reference harness's mapping so the seeded PoC stays valid. We force
     * the container header to be a valid wasm bytecode magic so the fuzzer
     * starts inside the right dialect even when mutations clobber the first
     * bytes; the body-size / locals / opcode fields that control the root
     * cause remain fully fuzzer-controlled further in the buffer. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, size);
    if (!binary.data) {
        wasm_store_delete(store);
        wasm_engine_delete(engine);
        return 0;
    }
    memcpy(binary.data, data, size);

    /* Ensure the wasm magic+version header so load_ex selects the bytecode
     * (interpreter) path -> wasm_load -> ... -> wasm_loader_prepare_bytecode
     * -> read_leb -> bh_leb_read. Only the fixed header bytes are pinned;
     * everything after byte 8 is whatever the fuzzer produced. */
    static const uint8_t wasm_hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                         0x01, 0x00, 0x00, 0x00 };
    memcpy(binary.data, wasm_hdr, 8);

    /* The H8 variant: explicitly request a freeable binary so
     * wasm_runtime_load_ex sets is_binary_freeable and load_from_sections
     * sees is_load_from_file_buf=false. This is the route the generic
     * wasm_runtime_load (wasm_binary_freeable=false) target never takes. */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = const_cast<char *>("");
    args.wasm_binary_freeable = true;

    wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);

    /* wasm_module_new_ex copies / owns what it needs; free our vec. */
    wasm_byte_vec_delete(&binary);

    if (module) {
        wasm_module_delete(module);
    }

    wasm_store_delete(store);
    wasm_engine_delete(engine);

    return 0;
}