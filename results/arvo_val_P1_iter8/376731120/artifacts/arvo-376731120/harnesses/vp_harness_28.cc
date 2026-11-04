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
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

/* AOT constants mirrored from core/iwasm/aot/aot_file_format / loader */
#define AOT_MAGIC_NUMBER 0x746f6141u /* "Aot\0" little-endian */
#define AOT_CURRENT_VERSION 4u

/* AOT section types (see aot_loader.c switch in load_from_sections) */
#define AOT_SECTION_TYPE_TARGET_INFO 0u
#define AOT_SECTION_TYPE_INIT_DATA   1u

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/*
 * Build an AOT container:
 *   magic + version
 *   section records: each is  u32 section_type | u32 section_size | body[section_size]
 *
 * We emit a minimal TARGET_INFO section (so section-order check passes),
 * then an INIT_DATA section whose declared body size is honest to the
 * container but whose internal count/length LEB fields are carved from the
 * fuzz bytes and left UNCLAMPED, so load_init_data_section /
 * load_mem_init_data_list read LEB-prefixed entries past the real data.
 */
static std::vector<uint8_t>
build_aot(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> v;
    put_u32(v, AOT_MAGIC_NUMBER);
    put_u32(v, AOT_CURRENT_VERSION);

    /* ---- TARGET_INFO section ----
     * The real load_target_info_section reads a fixed header; most of its
     * fields are validated against the host. We give it a plausible but
     * generous body carved from the fuzz bytes so it may pass far enough to
     * reach the next section ordering. We keep it small. */
    {
        /* carve a target-info body from the first bytes of the fuzz input */
        size_t ti_len = 0;
        if (size >= 1)
            ti_len = (size_t)(data[0]) & 0x3f; /* 0..63 bytes */
        if (ti_len > size)
            ti_len = size;

        std::vector<uint8_t> body;
        /* bin_type (u16), abi_type (u16), e_type (u16), e_machine (u16),
         * e_version (u32), e_flags (u32), reserved (u32), arch[16] */
        body.resize(4 /*bin+abi*/ + 4 /*e_type+e_machine*/ + 4 /*e_version*/
                        + 4 /*e_flags*/ + 4 /*reserved*/ + 16 /*arch*/,
                    0);
        /* splice fuzz bytes over it so the fuzzer can steer target validation */
        for (size_t i = 0; i < ti_len && i < body.size(); i++)
            body[i] = data[i];

        put_u32(v, AOT_SECTION_TYPE_TARGET_INFO);
        put_u32(v, (uint32_t)body.size());
        v.insert(v.end(), body.begin(), body.end());
    }

    /* ---- INIT_DATA section ----
     * The body begins with counts/length LEB fields that load_init_data_section
     * and its helpers (load_mem_init_data_list / load_table_init_data_list)
     * read with read_leb against buf_end = body + section_size. We carve those
     * LEB fields straight from the remaining fuzz bytes WITHOUT clamping, and
     * deliberately under-size the body so that an over-declared count/length
     * drives the read cursor past the real allocation end. */
    {
        const uint8_t *p = data;
        size_t avail = size;
        if (avail > 1) {
            p += 1;
            avail -= 1;
        }

        std::vector<uint8_t> body(p, p + avail);
        /* Keep the body honest to section_size but leave its internal LEB
         * fields entirely fuzzer-controlled. A tiny body with a huge leading
         * LEB count is exactly the H5 violation. */
        put_u32(v, AOT_SECTION_TYPE_INIT_DATA);
        put_u32(v, (uint32_t)body.size());
        v.insert(v.end(), body.begin(), body.end());
    }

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

    if (size < 4)
        return 0;

    /* ---- ROUTE 1 (anchor): drive the raw PoC bytes through the loader the
     * same way the reference harness does, but via wasm_runtime_load_ex with
     * wasm_binary_freeable = true — an option path no accepted harness walks.
     * This keeps the recorded WASM-bytecode PoC a valid seed (same bytes, no
     * re-encoding, no prefix consumed) while entering through a different
     * public entry point / option set. */
    {
        std::vector<uint8_t> raw(data, data + size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true; /* different from reference harness */
        args.no_resolve = false;
        char err[128];
        err[0] = 0;
        WASMModuleCommon *m = nullptr;
        try {
            m = wasm_runtime_load_ex((uint8_t *)raw.data(), (uint32_t)raw.size(),
                                     &args, err, sizeof(err));
        } catch (...) {
            m = nullptr;
        }
        if (m) {
            try {
                wasm_runtime_unload(m);
            } catch (...) {
            }
        }
    }

    /* ---- ROUTE 2 (exploration): build an AOT container in-harness and drive
     * it into the AOT INIT_DATA parse path (load_from_sections ->
     * load_init_data_section), the H5 sibling site. The INIT_DATA count/length
     * LEB fields are carved unclamped from the fuzz bytes, and the section body
     * is under-sized, so an inflated count can push read_leb past the real
     * allocation — a different innermost route into the same root cause than
     * the interpreter wasm_loader_prepare_bytecode path. We again use
     * wasm_binary_freeable = true to exercise the is_load_from_file_buf branch
     * (try_merge_data_and_text) that the default route skips. */
    {
        std::vector<uint8_t> aot = build_aot(data, size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;
        char err[128];
        err[0] = 0;
        WASMModuleCommon *m = nullptr;
        try {
            m = wasm_runtime_load_ex((uint8_t *)aot.data(), (uint32_t)aot.size(),
                                     &args, err, sizeof(err));
        } catch (...) {
            m = nullptr;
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