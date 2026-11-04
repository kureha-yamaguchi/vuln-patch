#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* AOT loader public entry point (route-in for the AOT sibling format). */
struct AOTModule;
extern "C" AOTModule *
aot_load_from_aot_file(const uint8 *buf, uint32 size, const LoadArgs *args,
                       char *error_buf, uint32 error_buf_size);

extern "C" void
aot_unload(AOTModule *module);

/* AOT container constants (mirroring core/iwasm/aot/aot_loader.c expectations).
 * AOT_MAGIC_NUMBER is "\0aot" in little-endian layout as emitted below. */
static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* Emit a section header: section_type (u32) + section_size (u32) + body. */
static void
put_section(std::vector<uint8_t> &v, uint32_t type,
            const uint8_t *body, uint32_t body_size, uint32_t declared_size)
{
    put_u32(v, type);
    /* declared_size is what the loader trusts; may differ from real body_size
     * so the fuzzer can over-declare and drive the over-read assumption. */
    put_u32(v, declared_size);
    v.insert(v.end(), body, body + body_size);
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

    /* ---- ANCHOR: feed the raw bytes to the generic loader exactly like the
     * reference harness does, preserving the PoC byte-to-API mapping so the
     * recorded WASM PoC still reaches the original site. ---- */
    {
        std::vector<uint8_t> myData(data, data + size);
        char err[128] = { 0 };
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32)myData.size(), err, sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /* ---- EXPLORE (H4): build an AOT container and drive it through the AOT
     * loader route (aot_load_from_aot_file), which no accepted harness calls.
     * The fuzzer owns the FUNCTION-section body and its declared size, so it
     * can over-declare section_body_size relative to the real buffer, pushing
     * the read cursor in load_function_section past the true allocation and
     * reaching read_leb -> bh_leb_read along the AOT sibling path. ---- */
    if (size >= 8) {
        /* AOT magic number and current version are read from the container
         * via read_uint32 in load(). We derive them from the fuzz bytes so the
         * fuzzer can discover valid magic/version through mutation, but we seed
         * plausible structure around them. Carve a declared-size delta and a
         * section-type selector from the first bytes. */
        uint32_t magic = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                         | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        uint32_t version = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                           | ((uint32_t)data[6] << 16)
                           | ((uint32_t)data[7] << 24);

        /* Remaining bytes become the section body payload the loader parses as
         * LEB fields. Give the fuzzer the whole range for the declared size. */
        const uint8_t *body = (size > 8) ? data + 8 : data;
        uint32_t body_size = (uint32_t)(size > 8 ? size - 8 : 0);

        /* over-declare the section size: take a delta from the body so the
         * fuzzer can inflate the trusted size field well past the real body. */
        uint32_t declared_extra = 0;
        if (body_size >= 2)
            declared_extra = (uint32_t)body[0] | ((uint32_t)body[1] << 8);
        uint32_t declared_size = body_size + declared_extra;

        std::vector<uint8_t> aot;
        /* container header: magic + version (read by load()) */
        put_u32(aot, magic);
        put_u32(aot, version);

        /* TARGET_INFO section must come first per load_from_sections ordering;
         * emit it with a small body carved from fuzz bytes, honestly sized. */
        {
            uint32_t ti_body_sz = body_size > 16 ? 16 : body_size;
            put_section(aot, /*AOT_SECTION_TYPE_TARGET_INFO=*/0, body,
                        ti_body_sz, ti_body_sz);
        }

        /* FUNCTION section (type index 2 in the AOT enum family). Over-declare
         * its size so load_function_section trusts a buf_end beyond the real
         * allocation — the H4 sibling of the code_size assumption. */
        put_section(aot, /*AOT_SECTION_TYPE_FUNCTION=*/2, body, body_size,
                    declared_size);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = false;

        char err2[128] = { 0 };
        AOTModule *am = aot_load_from_aot_file(
            aot.data(), (uint32)aot.size(), &args, err2, sizeof(err2));
        if (am) {
            aot_unload(am);
        }
    }

    return 0;
}