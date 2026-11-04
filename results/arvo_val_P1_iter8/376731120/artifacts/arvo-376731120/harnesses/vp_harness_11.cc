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
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

static void ensure_init()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    /* Two modes based on the first byte:
     *   mode 0: anchor — feed the fuzz bytes straight through, keeping the
     *           PoC bytes-to-API mapping so the recorded seed still reaches
     *           the loader (it is itself a valid wasm container).
     *   mode 1: H7 variant — synthesise a container whose Type section
     *           declares param/result counts carved from the fuzz bytes,
     *           so load_types reads value-type bytes past the section bound.
     *
     * The seed PoC starts with 0x00 ('\0asm'), so it naturally takes the
     * anchor branch; libFuzzer mutations flip into the variant branch.
     */
    if (size < 1)
        return 0;

    uint8_t mode_sel = data[0];

    /* Anchor branch: the PoC itself is a full wasm module beginning with
     * 0x00. Pass the bytes exactly as the reference harness does, but via
     * the _ex entry with a non-default LoadArgs (freeable buffer, named) —
     * a route no accepted harness drives. */
    if ((data[0] == 0x00) || (mode_sel & 0x01) == 0) {
        std::vector<uint8_t> buf(data, data + size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"h7-anchor";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        WASMModuleCommon *module = nullptr;
        try {
            module = wasm_runtime_load_ex((uint8_t *)buf.data(), (uint32)size,
                                          &args, nullptr, 0);
        }
        catch (...) {
            return 0;
        }
        if (module) {
            try {
                wasm_runtime_unload(module);
            }
            catch (...) {
                return 0;
            }
        }
        return 0;
    }

    /* ---- H7 variant: construct a Type section with an over-declared
     *      param_count (and optionally result_count) whose value-type
     *      bytes are not all present in the section / file buffer. ---- */

    /* Carve the controlling fields from the fuzz input. Give the fuzzer the
     * whole range — do NOT clamp to safe values. */
    const uint8_t *p = data + 1;
    size_t avail = size - 1;

    /* We need at least a couple of control bytes; the rest become payload
     * value-type bytes that the fuzzer owns. */
    if (avail < 2)
        return 0;

    /* param_count and result_count LEB bytes carved directly. We write them
     * as single-byte LEBs for small values, or as 5-byte LEBs for large ones,
     * depending on fuzz control. */
    uint8_t ctrl = p[0];
    uint8_t count_kind = p[1];
    p += 2;
    avail -= 2;

    /* Build the Type section body (without the section id/size prefix):
     *   vec(functype):
     *     type_count (LEB) = 1
     *     functype:
     *       0x60
     *       param_count (LEB)   <-- attacker controlled, possibly huge
     *       param value types   <-- only the fuzz remainder, likely short
     *       result_count (LEB)
     *       result value types
     */
    std::vector<uint8_t> sec;

    /* type_count = 1 */
    sec.push_back(0x01);
    /* functype tag */
    sec.push_back(0x60);

    /* Emit param_count as LEB. count_kind decides size/magnitude. */
    auto emit_leb_u32 = [&](std::vector<uint8_t> &out, uint32_t v) {
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v)
                b |= 0x80;
            out.push_back(b);
        } while (v);
    };

    uint32_t param_count;
    if (count_kind & 0x80) {
        /* large, multi-byte LEB — exercises the "count exceeds remaining
         * bytes" path hard */
        param_count = 0x1000u + ((uint32_t)ctrl << 4) + (count_kind & 0x7f);
    }
    else {
        /* small-ish but still typically larger than the payload we provide */
        param_count = (uint32_t)ctrl + 2u;
    }
    emit_leb_u32(sec, param_count);

    /* Append the fuzz remainder as the (deliberately insufficient) value-type
     * payload. These are the bytes load_types will try to read param_count of,
     * walking past the section/file bound when param_count > avail. */
    for (size_t i = 0; i < avail; i++)
        sec.push_back(p[i]);

    /* result_count: another carved LEB (reuse ctrl rotated) */
    uint32_t result_count = (uint32_t)((ctrl >> 2) ^ count_kind);
    emit_leb_u32(sec, result_count);
    /* no result value-type bytes appended on purpose */

    /* Now assemble the full module:
     *   '\0asm' 0x01 0x00 0x00 0x00
     *   section id 0x01 (Type)
     *   section size (LEB) = sec.size()
     *   sec...
     */
    std::vector<uint8_t> mod;
    const uint8_t header[8] = { 0x00, 0x61, 0x73, 0x6d,
                                0x01, 0x00, 0x00, 0x00 };
    mod.insert(mod.end(), header, header + 8);

    mod.push_back(0x01); /* Type section id */

    /* Declared section size: let the fuzzer choose whether it matches the
     * real body (honest) or is smaller/larger (so section_body_size pushes
     * buf_end beyond the real allocation — the AOT-style sibling of the same
     * assumption). Derive it from ctrl so the fuzzer can drive both. */
    uint32_t decl_size;
    if (ctrl & 0x01) {
        /* honest size */
        decl_size = (uint32_t)sec.size();
    }
    else {
        /* over-declared: claim more than we actually append */
        decl_size = (uint32_t)sec.size() + (uint32_t)(count_kind & 0x3f) + 1u;
    }
    emit_leb_u32(mod, decl_size);

    mod.insert(mod.end(), sec.begin(), sec.end());

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"h7-type-variant";
    args.wasm_binary_freeable = true;
    args.no_resolve = false;

    WASMModuleCommon *module = nullptr;
    try {
        module = wasm_runtime_load_ex((uint8_t *)mod.data(), (uint32)mod.size(),
                                      &args, nullptr, 0);
    }
    catch (...) {
        return 0;
    }

    if (module) {
        try {
            wasm_runtime_unload(module);
        }
        catch (...) {
            return 0;
        }
    }

    return 0;
}