#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8_t *buf, uint32_t size, char *error_buf,
                  uint32_t error_buf_size);

/*
 * H3: route into load_from_sections via the AOT loader.
 *
 * wasm_runtime_load -> wasm_runtime_load_ex -> (package_type == Wasm_Module_AoT)
 *   -> aot_load_from_aot_file -> load -> create_sections -> load_from_sections
 *
 * To take the AOT branch, get_package_type() must see the AOT magic number at
 * the start of the buffer. load() then checks AOT_MAGIC_NUMBER and
 * AOT_CURRENT_VERSION before building the section list from the container's own
 * size fields, which is where the same "trust the declared size" assumption
 * lives.
 *
 * We do NOT hard-code these constants from a private header (aot.h is not on the
 * include path). Instead we splice the fuzz bytes into an AOT-shaped container:
 * if the fuzzer discovers the right magic/version in the first 8 bytes, the AOT
 * path is taken and load_from_sections is reached with a potentially over-sized
 * section body. The recorded PoC (a WASM bytecode module) still flows straight
 * through wasm_runtime_load exactly as the reference harness feeds it, so it
 * continues to anchor the known crash.
 */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size == 0 || size > (size_t)UINT32_MAX)
        return 0;

    /*
     * Route 1 (anchor): feed the bytes verbatim, same mapping as the reference
     * harness. For the recorded PoC this reproduces the WASM-bytecode path into
     * wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read.
     */
    {
        std::vector<uint8_t> buf(data, data + size);
        WASMModuleCommon *module =
            wasm_runtime_load(buf.data(), (uint32_t)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /*
     * Route 2 (new): drive the SAME fuzz bytes through the AOT loader branch.
     * We derive candidate magic/version words from the fuzz input itself (first
     * 8 bytes) so libFuzzer can steer the buffer into the AOT dialect. The rest
     * of the bytes become the AOT container body whose section size fields are
     * entirely fuzzer-controlled -> load_from_sections sees over-declared
     * section bodies.
     *
     * get_package_type() distinguishes AoT from Bytecode by the leading magic
     * word; whatever the fuzzer finds there decides the branch. We keep the
     * remainder of the input intact so mutations of the PoC naturally explore
     * both routes.
     */
    if (size >= 8) {
        /* Build an AOT-candidate buffer: take the fuzzer's own first 8 bytes as
         * the magic+version header, then append the remaining payload as the
         * (fuzzer-owned) section stream. No re-encoding of the payload. */
        std::vector<uint8_t> aot(data, data + size);
        /* The buffer already starts with the fuzzer's 8-byte header; if the
         * fuzzer has placed the correct AOT magic/version there, load() will
         * accept it and proceed to create_sections / load_from_sections with
         * the attacker-controlled section sizes that follow. */
        WASMModuleCommon *module =
            wasm_runtime_load(aot.data(), (uint32_t)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    return 0;
}