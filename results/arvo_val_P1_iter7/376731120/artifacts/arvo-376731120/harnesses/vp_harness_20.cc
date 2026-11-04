#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* AOT container constants - mirror the values the aot_loader checks for. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

/* Put a little-endian uint32 into a byte vector. */
static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /*
     * ANCHOR: drive the raw (data,size) bytes into wasm_runtime_load exactly
     * as the reference harness does. This keeps the recorded PoC a valid seed
     * that reproduces the known crash through the interpreter loader path.
     */
    {
        std::vector<uint8_t> myData(data, data + size);
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32_t)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /*
     * EXPLORE (H4): build an AOT container around the fuzz bytes so that
     * wasm_runtime_load_ex takes the Wasm_Module_AoT branch into
     * aot_load_from_aot_file -> load -> load_from_sections -> the AOT
     * section parsers (load_function_section / load_init_data_section).
     *
     * We emit the fixed AOT magic + current version header, then splice the
     * fuzz bytes directly after as the raw section stream. create_sections
     * walks that stream reading section_type + section_size LEB/u32 framing
     * and dispatches into the parallel AOT loader implementation, which shares
     * the "trust the LEB-encoded count vs section_body_size" assumption.
     *
     * The library's own get_package_type decides the branch; we don't
     * re-implement it, we just supply a buffer whose first word matches the
     * AOT magic so the library classifies it as AOT. The version word is
     * carved from the fuzz bytes so libFuzzer can explore version acceptance.
     */
    if (size >= 4) {
        std::vector<uint8_t> aot;
        aot.reserve(size + 8);

        /* AOT magic number word (fixed so get_package_type returns AoT). */
        put_u32(aot, (uint32_t)AOT_MAGIC_NUMBER);

        /* Version word: carve from the first 4 fuzz bytes so the fuzzer can
         * drive it toward AOT_CURRENT_VERSION (whatever that is in this
         * build) and so mutations vary it freely. */
        uint32_t ver = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                       | ((uint32_t)data[2] << 16)
                       | ((uint32_t)data[3] << 24);
        put_u32(aot, ver);

        /* Remainder of the fuzz input becomes the raw AOT section stream;
         * create_sections parses section type/size framing from it and the
         * AOT loaders read LEB-encoded counts bounded by section_body_size. */
        if (size > 4)
            aot.insert(aot.end(), data + 4, data + size);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = "";
        /* flip wasm_binary_freeable to exercise the is_load_from_file_buf
         * variant of the bounds framing in load_from_sections. */
        args.wasm_binary_freeable = (size & 1) ? true : false;

        WASMModuleCommon *amod =
            wasm_runtime_load_ex((uint8_t *)aot.data(), (uint32_t)aot.size(),
                                 &args, nullptr, 0);
        if (amod) {
            wasm_runtime_unload(amod);
        }
    }

    return 0;
}