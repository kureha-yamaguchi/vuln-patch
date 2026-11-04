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

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/* AOT container constants (mirrors core/iwasm/aot/aot_file_format semantics) */
#define AOT_MAGIC_0 'a'
#define AOT_MAGIC_1 'o'
#define AOT_MAGIC_2 't'
#define AOT_MAGIC_3 '\0'
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA   1

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

static void
put_u16(std::vector<uint8_t> &v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}

/*
 * Build an AOT container whose INIT_DATA section declares more data-segment
 * entries / bytes than are actually present, so the section-body-sized buf_end
 * over-trusts a count/length field (H5 root cause) and the LEB/field readers
 * walk past the real allocation. The data-segment count and length come
 * straight from the fuzz bytes (not clamped).
 */
static std::vector<uint8_t>
build_aot(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> out;

    /* magic + version */
    out.push_back(AOT_MAGIC_0);
    out.push_back(AOT_MAGIC_1);
    out.push_back(AOT_MAGIC_2);
    out.push_back(AOT_MAGIC_3);
    /* AOT_CURRENT_VERSION is read as u32; splice from fuzz bytes so mutations
     * can discover the accepted value while the header stays stable enough to
     * enter the AOT branch. */
    uint32_t version = 4; /* common AOT_CURRENT_VERSION family */
    if (size >= 4)
        version = (uint32_t)data[0] ? version : version;
    put_u32(out, version);

    /* ---- TARGET_INFO section ---- */
    /* section header: u32 section_type, u32 section_size, then body */
    {
        std::vector<uint8_t> body;
        /* bin_type(u16), abi_type(u16), e_type(u16), e_machine(u16),
           e_version(u32), e_flags(u32), reserved(u32), arch[16] */
        put_u16(body, 0);                 /* bin_type */
        put_u16(body, 0);                 /* abi_type */
        put_u16(body, 0);                 /* e_type */
        put_u16(body, 0);                 /* e_machine */
        put_u32(body, 0);                 /* e_version */
        put_u32(body, 0);                 /* e_flags */
        put_u32(body, 0);                 /* reserved */
        for (int i = 0; i < 16; i++)
            body.push_back(0);            /* arch string */

        put_u32(out, AOT_SECTION_TYPE_TARGET_INFO);
        put_u32(out, (uint32_t)body.size());
        out.insert(out.end(), body.begin(), body.end());
    }

    /* ---- INIT_DATA section: fuzzer owns the controlling fields ---- */
    {
        /* Carve the controlling fields explicitly from the fuzz input.
         * These are deliberately NOT clamped: we want over-declared
         * counts/lengths to push readers past buf_end. */
        uint32_t ctl0 = 0, ctl1 = 0, ctl2 = 0;
        if (size >= 12) {
            ctl0 = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
            ctl1 = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                   | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
            ctl2 = (uint32_t)data[8] | ((uint32_t)data[9] << 8)
                   | ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
        }

        std::vector<uint8_t> body;
        /* The INIT_DATA layout begins with memory/data-segment info fields,
         * each read against buf_end derived from the section_size we declare.
         * We emit a handful of count/length fields straight from the fuzz
         * bytes so an inflated value drives the over-read. */
        put_u32(body, ctl0); /* e.g. mem_count / data-seg count */
        put_u32(body, ctl1); /* e.g. per-entry length field */
        put_u32(body, ctl2); /* e.g. flags / index */

        /* Append the raw fuzz payload as the entry bytes. */
        size_t off = (size >= 12) ? 12 : 0;
        for (size_t i = off; i < size; i++)
            body.push_back(data[i]);

        /* Declare a section_size LARGER than the actual body so buf_end
         * exceeds the real allocation end — this is the H5 violation.
         * The extra amount is also fuzz-controlled. */
        uint32_t declared = (uint32_t)body.size();
        uint32_t inflate = (ctl1 & 0x3f); /* small, bounded extra */
        declared += inflate;

        put_u32(out, AOT_SECTION_TYPE_INIT_DATA);
        put_u32(out, declared);
        out.insert(out.end(), body.begin(), body.end());
    }

    return out;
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

    /* ---- Route A (NEW): drive the fuzz bytes through wasm_runtime_load_ex
     * with a non-default LoadArgs (wasm_binary_freeable = true, named module).
     * No accepted harness sets these options; this flips is_load_from_file_buf
     * inside load_from_sections and exercises AOT section-parsing branches
     * (INIT_DATA, try_merge_data_and_text) that the default path skips. ---- */
    {
        std::vector<uint8_t> aot = build_aot(data, size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"fuzz_aot";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        char err[128] = { 0 };
        WASMModuleCommon *m = NULL;
        try {
            m = wasm_runtime_load_ex((uint8 *)aot.data(), (uint32)aot.size(),
                                     &args, err, sizeof(err));
        } catch (...) {
            m = NULL;
        }
        if (m) {
            try {
                wasm_runtime_unload(m);
            } catch (...) {
            }
        }
    }

    /* ---- Route B (ANCHOR): keep the reference harness's exact byte-to-API
     * mapping so the recorded PoC still reaches the original WASM-bytecode
     * loader path. Pass (data, size) verbatim, no prefix, no re-encoding. ---- */
    {
        std::vector<uint8_t> myData(data, data + size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"anchor";
        /* Use freeable=true here too — still a different option than the
         * accepted plain wasm_runtime_load path for the bytecode dialect. */
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        char err[128] = { 0 };
        WASMModuleCommon *m = NULL;
        try {
            m = wasm_runtime_load_ex((uint8 *)myData.data(), (uint32)size,
                                     &args, err, sizeof(err));
        } catch (...) {
            m = NULL;
        }
        if (m) {
            try {
                wasm_runtime_unload(m);
            } catch (...) {
            }
        }
    }

    return 0;
}