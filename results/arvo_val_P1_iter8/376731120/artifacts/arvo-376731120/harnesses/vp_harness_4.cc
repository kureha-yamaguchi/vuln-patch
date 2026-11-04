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

/* AOT container constants (matching core/iwasm/aot/aot_loader.c) */
#define AOT_MAGIC_NUMBER 0x746F6100u /* "\0aot" little-endian */
/* AOT_CURRENT_VERSION in the vulnerable checkout; a wrong value is rejected
 * early, but the loader still exercises read_uint32/version path. We emit a
 * plausible value; the fuzzer can mutate it to find the accepted one. */
#define AOT_CURRENT_VERSION 4

/* AOT section types (core/iwasm/aot/aot_module.h ordering) */
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1
#define AOT_SECTION_TYPE_TEXT 2
#define AOT_SECTION_TYPE_FUNCTION 3

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/*
 * H4: drive wasm_runtime_load into the AOT loader's load_function_section via
 * an AOT container whose FUNCTION section declares a size larger than the real
 * payload. create_sections in aot_loader.c derives each AOTSection's
 * section_body_size from a size field in the container; load_from_sections then
 * hands buf_end = body + section_body_size to load_function_section, which
 * reads per-function LEB fields against that over-declared bound -- the same
 * trust-the-declared-size assumption that bit the interpreter's
 * wasm_loader_prepare_bytecode.
 *
 * We build the fixed magic/version and a TARGET_INFO section header to satisfy
 * the section-order check, then splice fuzz bytes into the FUNCTION section's
 * declared-size field and body so the fuzzer owns the controlling values.
 *
 * The AOT section layout in create_sections is:
 *   u32 section_type
 *   u32 section_size
 *   <section_size bytes of body>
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

    /* Carve a few controlling fields explicitly from the fuzz input. */
    if (size < 8)
        return 0;

    /* First 4 bytes: declared FUNCTION section size (over/under-declared). */
    uint32_t func_decl_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                              | ((uint32_t)data[2] << 16)
                              | ((uint32_t)data[3] << 24);
    /* Next 4 bytes: declared TARGET_INFO section size. */
    uint32_t ti_decl_size = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                            | ((uint32_t)data[6] << 16)
                            | ((uint32_t)data[7] << 24);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Clamp declared sizes only against runaway allocation, not against the
     * truth: we deliberately let them exceed the real body to exercise the
     * bound assumption. Cap to keep create_sections' loader_mmap sane-ish but
     * still allow over-declaration beyond the real bytes. */
    if (func_decl_size > 0x2000)
        func_decl_size = func_decl_size & 0x1fff;
    if (ti_decl_size > 0x400)
        ti_decl_size = ti_decl_size & 0x3ff;

    std::vector<uint8_t> container;

    /* AOT header */
    le32(container, AOT_MAGIC_NUMBER);
    le32(container, AOT_CURRENT_VERSION);

    /* --- TARGET_INFO section (must come first per section-order check) --- */
    le32(container, AOT_SECTION_TYPE_TARGET_INFO);
    le32(container, ti_decl_size);
    /* Provide some bytes for the target-info body from the payload head. */
    {
        size_t avail = payload_len;
        size_t give = ti_decl_size;
        /* Emit up to 'give' bytes, using payload then zero-fill. We fill fewer
         * real bytes than declared when the payload is short, which also
         * exercises the over-declared-size path for TARGET_INFO. */
        for (size_t i = 0; i < give; i++) {
            if (i < avail)
                container.push_back(payload[i]);
            else
                container.push_back(0);
        }
    }

    /* --- FUNCTION section with an over-declared size --- */
    le32(container, AOT_SECTION_TYPE_FUNCTION);
    le32(container, func_decl_size);
    /* Fill the FUNCTION body with the remainder of the fuzz payload. Crucially
     * we do NOT pad the real container up to func_decl_size: the declared size
     * can exceed the actual bytes we append, so buf_end derived from the
     * declared size points past the true allocation end. */
    {
        size_t start = (ti_decl_size <= payload_len) ? ti_decl_size : payload_len;
        for (size_t i = start; i < payload_len; i++)
            container.push_back(payload[i]);
        /* Intentionally leave the real body shorter than func_decl_size in the
         * common case so the loader trusts an inflated bound. */
    }

    if (container.size() < 4)
        return 0;

    /* libfuzzer forbids mutating Data; container is our own copy already. */
    std::vector<uint8_t> buf(container.begin(), container.end());

    char error_buf[128];
    error_buf[0] = '\0';

    WASMModuleCommon *module = nullptr;
    /* Public entry point: wasm_runtime_load. get_package_type sees the AOT
     * magic and routes to aot_load_from_aot_file -> load -> create_sections
     * -> load_from_sections -> load_function_section, the H4 sibling site. */
    module = wasm_runtime_load((uint8_t *)buf.data(), (uint32_t)buf.size(),
                               error_buf, (uint32_t)sizeof(error_buf));

    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}