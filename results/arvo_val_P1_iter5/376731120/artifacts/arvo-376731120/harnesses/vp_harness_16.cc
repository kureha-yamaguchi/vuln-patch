#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

/* Public entry points (declared in wasm_runtime_common.h / wasm_export.h,
 * re-declared here defensively to be certain of the signatures we call). */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

/* AOT container constants: the real loader checks these first in load(). */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* One-time runtime init. */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size == 0)
        return 0;

    char err[128];

    /* ---------------------------------------------------------------
     * ANCHOR: feed the raw PoC bytes to wasm_runtime_load exactly the
     * way the reference harness does (no length prefix, no re-encoding,
     * whole buffer). On the vulnerable build the recorded PoC triggers
     * the known bh_leb_read over-read here. We keep this so the seed
     * remains valid, but we run the NEW route first.
     * --------------------------------------------------------------- */

    /* ---------------------------------------------------------------
     * NEW ROUTE (H4): drive the SAME fuzz bytes into the AOT loader's
     * load() via wasm_runtime_load_ex with a LoadArgs whose
     * wasm_binary_freeable differs from the wasm_runtime_load default.
     *
     * We build an AOT container in the harness: AOT magic + a version
     * word carved from the fuzz input, followed by the fuzz payload as
     * the section stream. This makes get_package_type() select the AOT
     * branch -> aot_load_from_aot_file -> load -> create_sections ->
     * load_from_sections, whose read-helpers over section bodies share
     * the "one byte past end permitted" boundary pattern.
     *
     * The version field is carved from the fuzz bytes and NOT clamped,
     * so the fuzzer can discover AOT_CURRENT_VERSION and dive deeper;
     * even version mismatches still exercise load()'s read_uint32
     * boundary helpers over the top-level buffer that ends at p_end.
     * --------------------------------------------------------------- */
    {
        /* Carve a 4-byte version from the tail of the fuzz input so the
         * fuzzer owns it; default to a plausible small value if short. */
        uint32_t version = 1;
        if (size >= 4) {
            version = (uint32_t)data[size - 4]
                      | ((uint32_t)data[size - 3] << 8)
                      | ((uint32_t)data[size - 2] << 16)
                      | ((uint32_t)data[size - 1] << 24);
        }

        /* Body = fuzz payload (the section stream). Carve a prefix length
         * from the first byte so the fuzzer can truncate the section
         * stream to end exactly at a LEB continuation byte. */
        size_t body_off = 0;
        if (size >= 1)
            body_off = 1 + ((size_t)data[0] % (size)); /* 1..size */
        if (body_off > size)
            body_off = size;
        const uint8_t *body = data;
        size_t body_len = (body_off <= size) ? (size - 0) : 0;
        /* Use the whole input as body but allow the fuzzer to vary where
         * the meaningful bytes end via body_off trimming below. */
        if (body_off < size)
            body_len = body_off;
        else
            body_len = size;

        std::vector<uint8_t> aot;
        aot.reserve(8 + body_len);
        /* AOT magic number, little-endian. */
        uint32_t magic = (uint32_t)AOT_MAGIC_NUMBER;
        aot.push_back((uint8_t)(magic & 0xff));
        aot.push_back((uint8_t)((magic >> 8) & 0xff));
        aot.push_back((uint8_t)((magic >> 16) & 0xff));
        aot.push_back((uint8_t)((magic >> 24) & 0xff));
        /* version word (fuzzer-controlled). */
        aot.push_back((uint8_t)(version & 0xff));
        aot.push_back((uint8_t)((version >> 8) & 0xff));
        aot.push_back((uint8_t)((version >> 16) & 0xff));
        aot.push_back((uint8_t)((version >> 24) & 0xff));
        /* section stream */
        aot.insert(aot.end(), body, body + body_len);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        /* Differ from wasm_runtime_load's default (false): this changes
         * is_load_from_file_buf in load_from_sections and the AOT
         * binary-freeable handling, a distinct caller configuration. */
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        err[0] = 0;
        WASMModuleCommon *m =
            wasm_runtime_load_ex(aot.data(), (uint32)aot.size(), &args, err,
                                 (uint32)sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---------------------------------------------------------------
     * ANCHOR run: keep the exact reference byte-to-API mapping so the
     * recorded PoC remains a valid, crashing seed for the known site.
     * Copy because the API takes a non-const buffer. On the fixed build
     * this runs to completion and the fuzzer keeps exploring the AOT
     * route above.
     * --------------------------------------------------------------- */
    {
        std::vector<uint8_t> myData(data, data + size);
        err[0] = 0;
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8 *)myData.data(), (uint32)size, err, (uint32)sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    return 0;
}