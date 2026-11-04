#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* AOT constants (mirrored from aot loader; fixed on-disk format values) */
#define AOT_MAGIC_NUMBER 0x746f6100u /* "\0aot" little-endian */
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4u
#endif
#define AOT_SECTION_TYPE_TARGET_INFO 0u
#define AOT_SECTION_TYPE_FUNCTION 3u

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

static void
le16(std::vector<uint8_t> &v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}

/* Build a minimal AOT container:
 *   magic, version
 *   section: TARGET_INFO  (section_type u32, section_size u32, body)
 *   section: FUNCTION     (section_type u32, section_size u32, body)
 * The FUNCTION section body and its declared section_size are carved from
 * the fuzz bytes so load_function_section sees a size-derived buf_end that
 * may exceed what it can safely read -- the H4 sibling of the LEB over-read.
 */
static std::vector<uint8_t>
build_aot(const uint8_t *data, size_t size, uint32_t func_sec_declared_size)
{
    std::vector<uint8_t> v;

    le32(v, AOT_MAGIC_NUMBER);
    le32(v, AOT_CURRENT_VERSION);

    /* --- TARGET_INFO section --- */
    /* A plausible target_info body: bin_type(u16), abi_type(u16),
     * e_type(u16), e_machine(u16), e_version(u32), e_flags(u32),
     * reserved(u32), arch[16].  Fill with benign values matching the
     * host so load_target_info_section has a chance to pass. */
    std::vector<uint8_t> ti;
    le16(ti, 0);            /* bin_type */
    le16(ti, 0);            /* abi_type */
    le16(ti, 0);            /* e_type */
    le16(ti, 0);            /* e_machine */
    le32(ti, 0);            /* e_version */
    le32(ti, 0);            /* e_flags */
    le32(ti, 0);            /* reserved */
    for (int i = 0; i < 16; i++)
        ti.push_back(0);    /* arch string */

    le32(v, AOT_SECTION_TYPE_TARGET_INFO);
    le32(v, (uint32_t)ti.size());
    v.insert(v.end(), ti.begin(), ti.end());

    /* --- FUNCTION section --- */
    /* Body comes straight from the fuzz payload. The declared size is
     * carved separately and left unclamped so the fuzzer can over-declare
     * it relative to the actual appended body, exercising the size-derived
     * buf_end assumption in load_function_section / its LEB reads. */
    le32(v, AOT_SECTION_TYPE_FUNCTION);
    le32(v, func_sec_declared_size);
    v.insert(v.end(), data, data + size);

    return v;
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

    /* ---- ANCHOR: feed the PoC bytes to the API exactly as the
     * reference harness does (same byte-to-API mapping, no prefix,
     * no re-encode). On the vulnerable build this reproduces the
     * recorded interpreter LEB over-read. ---- */
    {
        std::vector<uint8_t> myData(data, data + size);
        char err[128] = { 0 };
        WASMModuleCommon *m = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32)size, err, sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---- EXPLORE (H4): drive the SAME fuzz bytes through the AOT
     * FUNCTION-section route, which no accepted harness exercises.
     * We synthesise an AOT container whose FUNCTION section declares a
     * size that we carve from the fuzz bytes (unclamped), then hand it
     * to the public wasm_runtime_load, which dispatches by magic into
     * aot_load_from_aot_file -> load -> load_from_sections ->
     * load_function_section -> LEB readers. ---- */
    {
        /* Carve the declared FUNCTION section size from the first 4 bytes
         * of the payload if available; otherwise fall back to the raw
         * body length. Left fully fuzzer-controlled so it can exceed the
         * real body and push buf_end past the allocation. */
        uint32_t declared;
        const uint8_t *body = data;
        size_t body_size = size;

        if (size >= 4) {
            declared = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                       | ((uint32_t)data[2] << 16)
                       | ((uint32_t)data[3] << 24);
            body = data + 4;
            body_size = size - 4;
        }
        else {
            declared = (uint32_t)size;
        }

        std::vector<uint8_t> aot = build_aot(body, body_size, declared);

        char err[128] = { 0 };
        WASMModuleCommon *m = wasm_runtime_load(
            (uint8_t *)aot.data(), (uint32)aot.size(), err, sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* Also try: declared size derived from the tail bytes, so the body is
     * taken whole and only the length field is mutated independently. This
     * opens a second shaping of the same FUNCTION-section bound. */
    if (size >= 2) {
        uint32_t declared = (uint32_t)data[size - 1]
                            | ((uint32_t)data[size - 2] << 8);
        /* scale it up so it can realistically overshoot the body */
        declared = declared * 7u + 1u;

        std::vector<uint8_t> aot = build_aot(data, size, declared);

        char err[128] = { 0 };
        WASMModuleCommon *m = wasm_runtime_load(
            (uint8_t *)aot.data(), (uint32)aot.size(), err, sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    return 0;
}