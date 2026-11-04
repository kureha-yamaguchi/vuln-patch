#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* AOT container constants (from core/iwasm/aot/aot_loader.c / aot_file_format).
 * The AOT magic number is the ASCII "\0aot" little-endian word used by
 * get_package_type() to select the AoT branch.  AOT_CURRENT_VERSION is the
 * version the loader accepts.  We emit these literally so wasm_runtime_load()
 * dispatches into aot_load_from_aot_file() -> load() -> load_from_sections(),
 * which is the route this harness exists to open. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746F6100 /* "\0aot" */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

/* AOT section type that must come first for a valid section order. */
#ifndef AOT_SECTION_TYPE_TARGET_INFO
#define AOT_SECTION_TYPE_TARGET_INFO 0
#endif

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

static void
put_u32le(std::vector<uint8_t> &v, uint32_t x)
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

    /* We need a few control bytes before the payload.  If there are not
     * enough, just feed the raw bytes through so the PoC (a bytecode module)
     * still reaches the loader unchanged -- this keeps the recorded PoC a
     * valid seed while the mutated inputs explore the AOT dialect. */
    if (size < 8) {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *m = wasm_runtime_load(
            raw.empty() ? nullptr : (uint8 *)raw.data(), (uint32)raw.size(),
            nullptr, 0);
        if (m)
            wasm_runtime_unload(m);
        return 0;
    }

    /* Carve control fields explicitly from the fuzz input; give the fuzzer
     * the whole range on the fields that matter (section count, each
     * section's type and declared body size). */
    uint8_t num_sections = data[0];        /* how many sections to emit */
    uint8_t first_type = data[1];          /* type of the first section */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Limit to keep per-input work small and bounded. */
    if (num_sections == 0)
        num_sections = 1;
    if (num_sections > 8)
        num_sections = 8;

    std::vector<uint8_t> buf;
    buf.reserve(size + 64);

    /* AOT header: magic + version.  Emitting these literally makes
     * get_package_type() return Wasm_Module_AoT so the loader takes the
     * aot_load_from_aot_file() branch -- the new route for this harness. */
    put_u32le(buf, AOT_MAGIC_NUMBER);
    put_u32le(buf, AOT_CURRENT_VERSION);

    /* Build a section list.  create_sections() reads, per section:
     *   u32 section_type, u32 section_size, then <section_size> body bytes.
     * We let the fuzzer own section_type and section_size, and we splice the
     * fuzz payload into the body.  The crucial case for the bh_leb_read
     * off-by-one is a section whose declared size makes a LEB field end
     * exactly at buf + section_body_size (buf == buf_end at the continuation
     * byte).  By letting section_size be driven straight from fuzz bytes we
     * let the fuzzer discover that exact boundary. */
    size_t pos = 0;
    for (uint8_t s = 0; s < num_sections; s++) {
        if (pos >= payload_len)
            break;

        uint32_t sec_type;
        if (s == 0) {
            /* First section should normally be TARGET_INFO for valid order,
             * but we let the fuzzer override it via first_type to also probe
             * the invalid-order rejection path and other section readers. */
            sec_type = (first_type == 0) ? (uint32_t)AOT_SECTION_TYPE_TARGET_INFO
                                         : (uint32_t)first_type;
        }
        else {
            sec_type = payload[pos++];
            if (pos >= payload_len)
                break;
        }

        /* Declared body size: carve from fuzz bytes (two bytes, unclamped
         * within a sane cap so the whole buffer isn't one section). */
        uint32_t decl_size = payload[pos++];
        if (pos < payload_len)
            decl_size |= ((uint32_t)payload[pos++]) << 8;

        /* Amount of real body bytes we actually have left to supply. */
        size_t avail = payload_len - pos;

        /* The declared size is what the loader believes; the body we splice
         * is whatever remains. When decl_size differs from the bytes we
         * actually appended, the section_body/buf_end relationship is exactly
         * the controlled quantity in the root-cause statement. We cap the
         * emitted body so the harness stays fast, but keep decl_size as the
         * fuzzer chose it. */
        size_t emit = avail;
        if (emit > 512)
            emit = 512;

        put_u32le(buf, sec_type);
        put_u32le(buf, decl_size);

        for (size_t i = 0; i < emit; i++)
            buf.push_back(payload[pos + i]);
        pos += emit;
    }

    /* Drive the constructed AOT container through the public loader.  On the
     * vulnerable build this can hit bh_leb_read via load_from_sections'
     * per-section readers; on the fixed build the full harness runs and the
     * fuzzer explores the AOT section-parsing region from here. */
    WASMModuleCommon *module =
        wasm_runtime_load((uint8 *)buf.data(), (uint32)buf.size(), nullptr, 0);
    if (module)
        wasm_runtime_unload(module);

    return 0;
}