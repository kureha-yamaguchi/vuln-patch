#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <cstdint>
#include <cstddef>
#include <vector>

/* Public loader entry points (declared in wasm_runtime_common.h, but
 * re-declared defensively to match the vulnerable checkout signatures). */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* libFuzzer forbids mutating the given buffer, so copy it. The reference
     * harness's byte-to-API mapping is: the whole (data,size) IS the module
     * image, passed verbatim with no length prefix, no re-encoding. We keep
     * exactly that so the recorded PoC remains a valid seed. */
    if (size == 0)
        return 0;

    /* init runtime environment (reference harness does this per-call) */
    if (!wasm_runtime_init())
        return 0;

    /* ---- NEW ROUTE ----------------------------------------------------
     * Drive the SAME module bytes through wasm_runtime_load_ex with a
     * custom LoadArgs that flips wasm_binary_freeable. This is the H8-style
     * option path: wasm_binary_freeable == true causes
     * is_load_from_file_buf to be passed as false down into the loader,
     * which changes which bounds pointer the per-function-body LEB reads
     * trust. This public entry point + option set is not exercised by the
     * existing set, and it reaches the same wasm_loader_prepare_bytecode /
     * read_leb / bh_leb_read region that the PoC hits.
     *
     * We carve one control bit from the trailing fuzz byte so the fuzzer
     * can explore both freeable settings without disturbing the module
     * image that it feeds to the loader (we copy into a separate buffer). */
    {
        std::vector<uint8_t> freeable_copy(data, data + size);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = "";
        /* let the last byte of the input pick the option so both branches
         * get explored; do NOT clamp it to a "safe" value. */
        args.wasm_binary_freeable = (data[size - 1] & 0x01) ? true : false;
#ifdef WASM_ENABLE_WASM_CACHE
        /* field may not exist; guarded out */
#endif

        char err_ex[128] = { 0 };
        WASMModuleCommon *mod_ex = wasm_runtime_load_ex(
            (uint8 *)freeable_copy.data(), (uint32)size, &args, err_ex,
            (uint32)sizeof(err_ex));
        if (mod_ex) {
            wasm_runtime_unload(mod_ex);
        }
    }

    /* ---- ANCHOR -------------------------------------------------------
     * Reproduce the reference harness's exact mapping: pass the raw module
     * image to wasm_runtime_load. On the vulnerable build the recorded PoC
     * overreads in bh_leb_read here; on the fixed build this returns NULL
     * and the fuzzer continues exploring the new route above. */
    {
        std::vector<uint8_t> myData(data, data + size);
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8 *)myData.data(), (uint32)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /* destroy runtime environment */
    wasm_runtime_destroy();

    return 0; /* Values other than 0 and -1 are reserved for future use. */
}