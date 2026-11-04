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

/* AOT constants from the aot_loader; these are stable public ABI values. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

/* AOT section types (as declared in aot.h ordering used by load_from_sections) */
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1

static bool g_inited = false;

static void
put_u32_le(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        wasm_runtime_init();
        g_inited = true;
    }

    /*
     * ANCHOR: feed the raw bytes to wasm_runtime_load exactly as the
     * reference harness does. For the recorded (bytecode) PoC this reproduces
     * the original path through wasm_loader_prepare_bytecode -> read_leb ->
     * bh_leb_read. libFuzzer's mutations of the PoC keep exercising that path.
     */
    {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *m = wasm_runtime_load(
            (uint8_t *)raw.data(), (uint32)size, nullptr, 0);
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /*
     * EXPLORE (H3): build an AOT container around fuzz-controlled section
     * bytes and drive it through the AOT public entry (get_package_type ->
     * aot_load_from_aot_file -> load -> load_from_sections -> read_leb-style
     * body readers). This opens the AOT route into the same off-by-one bound
     * in bh_leb_read that the bytecode path does not cover.
     *
     * Container layout emitted here (the loader takes the AOT branch on this
     * magic/version), then fuzz-owned section records so that a section body
     * can end exactly at a LEB continuation byte:
     *
     *   u32  magic   = AOT_MAGIC_NUMBER
     *   u32  version = AOT_CURRENT_VERSION
     *   repeated sections:
     *     u32 section_type
     *     u32 section_size
     *     <section_size bytes of body>
     *
     * We carve section_type and the body from the fuzz input and give the
     * fuzzer the whole range of those fields (no clamping), so the body can
     * terminate right at buf_end while its last LEB still has the continuation
     * bit set.
     */
    if (size >= 2) {
        std::vector<uint8_t> aot;
        put_u32_le(aot, (uint32_t)AOT_MAGIC_NUMBER);
        put_u32_le(aot, (uint32_t)AOT_CURRENT_VERSION);

        /*
         * First section must be TARGET_INFO for load_from_sections to proceed
         * past the section-order check. Its body is fuzz-controlled so the
         * target-info readers (which use the same read-helpers/leb bound) run
         * over a body that ends exactly at buf_end.
         */
        size_t cut = (size_t)data[0] % (size + 1);
        const uint8_t *body = data;
        size_t body_len = cut;

        /* Section 0: TARGET_INFO, body = first `cut` fuzz bytes. */
        put_u32_le(aot, (uint32_t)AOT_SECTION_TYPE_TARGET_INFO);
        put_u32_le(aot, (uint32_t)body_len);
        aot.insert(aot.end(), body, body + body_len);

        /*
         * Section 1: fuzz-chosen type, body = remaining fuzz bytes. The type
         * byte is taken raw so the fuzzer can steer which section reader runs;
         * the body ends exactly at the declared size (buf_end), letting a
         * trailing LEB continuation byte sit at the boundary.
         */
        uint32_t next_type = (uint32_t)data[1];
        const uint8_t *rest = data + body_len;
        size_t rest_len = size - body_len;

        put_u32_le(aot, next_type);
        put_u32_le(aot, (uint32_t)rest_len);
        aot.insert(aot.end(), rest, rest + rest_len);

        WASMModuleCommon *am =
            wasm_runtime_load((uint8_t *)aot.data(), (uint32)aot.size(),
                              nullptr, 0);
        if (am) {
            wasm_runtime_unload(am);
        }
    }

    return 0;
}