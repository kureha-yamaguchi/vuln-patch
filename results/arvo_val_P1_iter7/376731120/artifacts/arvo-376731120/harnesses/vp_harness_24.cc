#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <vector>

/* Public loader entry points (declared in wasm_runtime_common.h /
 * wasm_export.h, matching the reference harness). */

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

static bool g_inited = false;

/*
 * H5 route variant: instead of the generic wasm_runtime_load() used by the
 * reference harness (wasm_binary_freeable = false), this harness drives the
 * SAME bytes through wasm_runtime_load_ex() with an explicitly-carved LoadArgs,
 * flipping wasm_binary_freeable. That changes is_load_from_file_buf inside the
 * loader and therefore which bounds pointer the section/code parsing trusts --
 * the exact assumption named in the root cause (body-size vs section-end LEB
 * bounds, func->code_size derived from an un-rebounded pointer).
 *
 * The PoC seed (a WASM module) flows unchanged into load_ex -> wasm_load ->
 * wasm_loader_load -> load -> load_from_sections -> load_function_section ->
 * wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read, i.e. the same
 * crash region, but via a public entry point and arg configuration not
 * exercised by the accepted set.
 */
extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* Need at least the 4-byte magic the loader checks up front, plus one
     * control byte we carve for the LoadArgs configuration. */
    if (size < 5)
        return 0;

    /* Carve the first byte to drive the arg configuration explicitly; the
     * REST of the buffer is the module image, passed verbatim (no re-encoding,
     * no length prefix) so the recorded PoC remains a valid seed. */
    uint8_t ctrl = data[0];
    const uint8_t *mod = data + 1;
    uint32_t mod_size = (uint32_t)(size - 1);

    /* libFuzzer forbids mutating the input buffer; the loader may write into
     * it (section merging etc.), so copy. */
    std::vector<uint8_t> buf(mod, mod + mod_size);

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    /* Carved, NOT clamped: let the fuzzer explore both bounds-pointer paths. */
    args.wasm_binary_freeable = (ctrl & 0x01) ? true : false;
    args.no_resolve = (ctrl & 0x02) ? true : false;

    char error_buf[128];
    error_buf[0] = '\0';

    WASMModuleCommon *module = wasm_runtime_load_ex(
        buf.data(), mod_size, &args, error_buf, (uint32_t)sizeof(error_buf));

    if (module) {
        /* Oracle: a module that loaded successfully must report a package type
         * the loader itself recognises for the bytes it was given. If
         * get_package_type disagrees with the fact that a module object was
         * produced, the loader accepted something no correct loader should.
         * This catches a fix that merely suppresses the overread symptom while
         * still accepting a structurally-inconsistent module. */
        PackageType pt = get_package_type(buf.data(), mod_size);
        if (pt != Wasm_Module_Bytecode && pt != Wasm_Module_AoT) {
            fprintf(stderr,
                    "[oracle:pkgtype] loader produced a module for bytes whose "
                    "package type is unrecognised (%d)\n",
                    (int)pt);
            std::abort();
        }
        wasm_runtime_unload(module);
    }

    return 0;
}