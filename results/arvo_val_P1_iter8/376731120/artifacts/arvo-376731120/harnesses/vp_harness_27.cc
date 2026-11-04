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
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* AOT container constants (mirrors core/iwasm/aot/aot_loader.c expectations) */
#define AOT_MAGIC_NUMBER 0x746f6100u /* "\0aot" little-endian */
#define AOT_CURRENT_VERSION 4u

#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1

static bool g_inited = false;

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* Build an AOT container whose INIT_DATA section declares more entries/bytes
 * than the actual section body contains, so a size/count field read from the
 * section body pushes the LEB/read cursor past the true allocation end. The
 * fuzzer owns the data-segment count and length fields and the payload. */
static void
build_aot_container(const uint8_t *data, size_t size, std::vector<uint8_t> &out)
{
    le32(out, AOT_MAGIC_NUMBER);
    le32(out, AOT_CURRENT_VERSION);

    /* ---- TARGET_INFO section (required to be first) ----
     * Section framing in create_sections(): section_type (u32),
     * section_size (u32), then body. We give a minimal/attacker-shaped
     * target info body carved from the fuzz input. */
    {
        /* carve a small target-info body length from first bytes */
        uint32_t ti_len = 0;
        if (size >= 1)
            ti_len = (uint32_t)(data[0] & 0x3f); /* 0..63 */
        std::vector<uint8_t> body;
        for (uint32_t i = 0; i < ti_len && (size_t)(1 + i) < size; i++)
            body.push_back(data[1 + i]);
        le32(out, AOT_SECTION_TYPE_TARGET_INFO);
        le32(out, (uint32_t)body.size());
        out.insert(out.end(), body.begin(), body.end());
    }

    /* ---- INIT_DATA section ----
     * The declared section_size is taken straight from the fuzz input and
     * deliberately NOT clamped to the real payload, so load_init_data_section
     * reads its count/length LEB fields against a buf_end derived from a size
     * field that can exceed the true allocation. We splice the fuzz payload
     * into the body so the count/length fields are fuzzer-controlled. */
    {
        /* declared size field: fully fuzzer-controlled (4 bytes if present) */
        uint32_t declared_size = 0;
        size_t off = 0;
        if (size >= 4) {
            declared_size = (uint32_t)data[size - 4]
                            | ((uint32_t)data[size - 3] << 8)
                            | ((uint32_t)data[size - 2] << 16)
                            | ((uint32_t)data[size - 1] << 24);
        }
        else {
            declared_size = (uint32_t)size;
        }

        /* actual body: the remaining fuzz bytes (may be far smaller than
         * declared_size, which is exactly the over-declared case). */
        std::vector<uint8_t> body(data, data + size);

        le32(out, AOT_SECTION_TYPE_INIT_DATA);
        le32(out, declared_size); /* inflated / unvalidated on purpose */
        out.insert(out.end(), body.begin(), body.end());
        (void)off;
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        wasm_runtime_init();
        g_inited = true;
    }

    /* ---- ANCHOR ----
     * Keep the reference harness's exact byte-to-API mapping so the recorded
     * PoC still reaches wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read
     * on the vulnerable build. libfuzzer forbids mutating Data, so copy. */
    {
        std::vector<uint8_t> anchor(data, data + size);
        WASMModuleCommon *m = wasm_runtime_load(
            (uint8_t *)anchor.data(), (uint32)size, nullptr, 0);
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---- EXPLORE (H5): AOT INIT_DATA over-declared section ----
     * Build an AOT container in-harness so the loader takes the AOT branch
     * (aot_load_from_aot_file -> load -> load_from_sections ->
     *  load_init_data_section), driving the same size/count-trusting LEB reads
     * through a sibling format the interpreter fix did not touch. */
    {
        std::vector<uint8_t> aot;
        build_aot_container(data, size, aot);

        if (aot.size() >= 4 && aot.size() <= 0x7fffffffu) {
            WASMModuleCommon *m2 = wasm_runtime_load(
                (uint8_t *)aot.data(), (uint32)aot.size(), nullptr, 0);
            if (m2) {
                wasm_runtime_unload(m2);
            }
        }
    }

    return 0;
}