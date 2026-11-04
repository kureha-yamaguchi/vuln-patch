#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include <cstdint>
#include <cstddef>

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* AOT magic / version: must match aot_loader.c's AOT_MAGIC_NUMBER and
 * AOT_CURRENT_VERSION. "\0aot" little-endian = 0x746f6100. We emit raw bytes
 * so we don't depend on an unexported macro; the loader validates these two
 * fields and only continues into create_sections -> load_from_sections when
 * they match. If they ever change the AOT branch is simply skipped. */
static const uint8_t AOT_MAGIC_BYTES[4] = { 0x00, 'a', 'o', 't' };

static void
ensure_init()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

/* Build an AOT container whose section declares a body larger than the file,
 * so load_from_sections sets buf_end = body + oversized_size and the LEB
 * readers inside the load_* helpers walk past the real allocation. The fuzzer
 * owns the section type/size/body bytes. */
static std::vector<uint8_t>
build_aot(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> out;
    /* magic */
    out.insert(out.end(), AOT_MAGIC_BYTES, AOT_MAGIC_BYTES + 4);

    /* version: take 4 bytes from the fuzz input so libFuzzer can discover the
     * correct AOT_CURRENT_VERSION value; the loader rejects a wrong version
     * early, which is fine - it just doesn't reach load_from_sections. */
    uint32_t version = 0;
    if (size >= 4)
        memcpy(&version, data, 4);
    out.push_back((uint8_t)(version & 0xff));
    out.push_back((uint8_t)((version >> 8) & 0xff));
    out.push_back((uint8_t)((version >> 16) & 0xff));
    out.push_back((uint8_t)((version >> 24) & 0xff));

    const uint8_t *p = data;
    size_t rem = size;
    if (rem >= 4) {
        p += 4;
        rem -= 4;
    }

    /* First section must be TARGET_INFO (type 0) for load_from_sections to not
     * bail on "invalid section order". Then a second section whose declared
     * size exceeds what remains in the file. Section header layout used by
     * create_sections: u32 section_type, u32 section_size, then body. */
    auto emit_u32 = [&](uint32_t v) {
        out.push_back((uint8_t)(v & 0xff));
        out.push_back((uint8_t)((v >> 8) & 0xff));
        out.push_back((uint8_t)((v >> 16) & 0xff));
        out.push_back((uint8_t)((v >> 24) & 0xff));
    };

    /* carve controlling fields from the fuzz bytes */
    uint32_t sec0_type = 0; /* TARGET_INFO */
    uint32_t sec0_size = 0;
    uint32_t sec1_type = 0;
    uint32_t sec1_size = 0;

    if (rem >= 1)
        sec0_size = p[0];
    if (rem >= 2)
        sec1_type = p[1] & 0x0f; /* keep within known section-type range */
    /* give the fuzzer the full range for the oversized declared size */
    if (rem >= 6)
        memcpy(&sec1_size, p + 2, 4);
    else
        sec1_size = 0x7fffffffu;

    size_t consumed = (rem >= 6) ? 6 : rem;
    const uint8_t *body = p + consumed;
    size_t body_len = (rem > consumed) ? (rem - consumed) : 0;

    /* section 0: TARGET_INFO with a small body carved from input */
    size_t sec0_body_avail = body_len / 2;
    if (sec0_size > sec0_body_avail)
        sec0_size = (uint32_t)sec0_body_avail;
    emit_u32(sec0_type);
    emit_u32(sec0_size);
    out.insert(out.end(), body, body + sec0_size);

    /* section 1: declared size is sec1_size (uncapped - may exceed file) but we
     * only append the remaining bytes, so section_body_size > real allocation,
     * exactly the over-declared-bound condition this harness probes. */
    const uint8_t *body2 = body + sec0_size;
    size_t body2_len = body_len - sec0_size;
    emit_u32(sec1_type);
    emit_u32(sec1_size);
    out.insert(out.end(), body2, body2 + body2_len);

    return out;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    /* ---- ANCHOR: feed the PoC bytes to the API exactly as the reference
     * harness does. On the vulnerable build the recorded PoC crashes here in
     * bh_leb_read via the interpreter loader. ---- */
    try {
        std::vector<uint8_t> myData(data, data + size);
        WASMModuleCommon *module =
            wasm_runtime_load((uint8_t *)myData.data(), (uint32)size, nullptr,
                              0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }
    catch (...) {
        return 0;
    }

    /* ---- EXPLORE: open the AOT route through the C-API validator, a public
     * entry point not exercised by the existing set. wasm_module_validate ->
     * wasm_runtime_load -> aot_load_from_aot_file -> load -> load_from_sections
     * with a section whose declared body size exceeds the real allocation. ---- */
    try {
        std::vector<uint8_t> aot = build_aot(data, size);

        wasm_engine_t *engine = wasm_engine_new();
        if (engine) {
            wasm_store_t *store = wasm_store_new(engine);
            if (store) {
                wasm_byte_vec_t binary;
                wasm_byte_vec_new_uninitialized(&binary, aot.size());
                if (binary.data) {
                    memcpy(binary.data, aot.data(), aot.size());
                    /* routes into load_from_sections for the AOT dialect */
                    (void)wasm_module_validate(store, &binary);
                }
                wasm_byte_vec_delete(&binary);
                wasm_store_delete(store);
            }
            wasm_engine_delete(engine);
        }
    }
    catch (...) {
        return 0;
    }

    return 0;
}