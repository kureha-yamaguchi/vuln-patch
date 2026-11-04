#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* AOT container constants (matches core/iwasm/aot/aot_file_format headers) */
#define AOT_MAGIC_NUMBER 0x746f6141u /* "Aot" */
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1

static bool g_inited = false;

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
 * Build an AOT container whose INIT_DATA section declares more entries/bytes
 * than are physically present, driving load_init_data_section ->
 * load_mem_init_data_list / read_leb against a size-derived buf_end that
 * exceeds the real allocation (H5 sibling of the bh_leb_read over-read).
 *
 * The fuzzer owns the controlling count/length fields and payload bytes.
 */
static std::vector<uint8_t>
build_aot_from_fuzz(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> out;

    /* AOT header: magic + version */
    put_u32(out, AOT_MAGIC_NUMBER);
    /* version read via read_uint32 in load(); use current-ish value from
     * input so the fuzzer can also explore the "unknown version" branch */
    uint32_t version = 0;
    if (size >= 4)
        version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    else
        version = 4; /* a plausible current version */
    put_u32(out, version);

    /* TARGET_INFO section: type(u32) + size(u32) + body.
     * create_sections reads section_type (u32) then section_size (u32),
     * then section_body of section_size bytes. load_target_info_section
     * parses it; we give it a minimal/attacker-controlled body so that the
     * loader proceeds to the INIT_DATA section. */
    {
        std::vector<uint8_t> body;
        /* A small target-info body; fuzzer can vary the tail bytes. */
        put_u16(body, 0);       /* bin_type */
        put_u16(body, 0);       /* abi_type */
        put_u16(body, 0);       /* e_type */
        put_u16(body, 0);       /* e_machine */
        put_u32(body, 0);       /* e_version */
        put_u32(body, 0);       /* e_flags */
        put_u32(body, 0);       /* feature_flags */
        /* reserved + arch string area; keep short, loader tolerant or will
         * bail — either way we have exercised a new route. */
        for (int i = 0; i < 16; i++)
            body.push_back(0);

        put_u32(out, AOT_SECTION_TYPE_TARGET_INFO);
        put_u32(out, (uint32_t)body.size());
        out.insert(out.end(), body.begin(), body.end());
    }

    /* INIT_DATA section: this is the H5 target. The section header declares
     * a section_size; load_from_sections sets buf_end = buf + section_size.
     * We carve the mem-init-data count and per-entry length fields straight
     * from the fuzz bytes WITHOUT clamping, then make the declared
     * section_size larger than the body actually present so the LEB/field
     * readers walk past the allocation. */
    {
        std::vector<uint8_t> body;

        /* Fuzzer-controlled prefix for the INIT_DATA body. We take the
         * remaining input bytes verbatim as the body so mutations of the PoC
         * directly drive the count/length fields parsed here. */
        const uint8_t *tail = data;
        size_t tail_len = size;
        if (tail_len > 4) {
            tail += 4;
            tail_len -= 4;
        }
        body.insert(body.end(), tail, tail + tail_len);

        /* Declare a section_size LARGER than the real body: this is the
         * over-declared size that makes buf_end exceed the true allocation,
         * the same assumption bh_leb_read trusts. Carve the inflation amount
         * from the input so the fuzzer explores the whole range. */
        uint32_t inflate = 0;
        if (size >= 2)
            inflate = ((uint32_t)data[size - 1] << 8) | data[size - 2];
        uint32_t declared = (uint32_t)body.size() + inflate;

        put_u32(out, AOT_SECTION_TYPE_INIT_DATA);
        put_u32(out, declared); /* > actual body bytes present */
        out.insert(out.end(), body.begin(), body.end());
    }

    return out;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        wasm_runtime_init();
        g_inited = true;
    }

    if (size < 4)
        return 0;

    /* ---- Route A: anchor on the recorded PoC byte-to-API mapping ----
     * Feed (data, size) to wasm_runtime_load exactly as the reference
     * harness does, so the recorded WASM-bytecode PoC still triggers its
     * crash site and remains a valid seed. */
    bool loaded_raw = false;
    {
        std::vector<uint8_t> raw(data, data + size);
        char err[128];
        err[0] = '\0';
        WASMModuleCommon *m = NULL;
        try {
            m = wasm_runtime_load((uint8_t *)raw.data(), (uint32_t)raw.size(),
                                  err, sizeof(err));
        } catch (...) {
            return 0;
        }
        if (m) {
            loaded_raw = true;
            try {
                wasm_runtime_unload(m);
            } catch (...) {
                return 0;
            }
        }
    }

    /* ---- Route B (NEW): drive the SAME fuzz bytes into the AOT INIT_DATA
     * parser via an in-harness AOT container, exercising the H5 sibling
     * (load_init_data_section) that the interpreter fix did not touch. ----
     * This reaches load_from_sections -> load_init_data_section ->
     * read_leb/bh_leb read with a size-derived buf_end that exceeds the
     * real allocation. */
    bool loaded_aot = false;
    {
        std::vector<uint8_t> aot = build_aot_from_fuzz(data, size);
        char err[128];
        err[0] = '\0';
        WASMModuleCommon *m = NULL;
        try {
            m = wasm_runtime_load((uint8_t *)aot.data(), (uint32_t)aot.size(),
                                  err, sizeof(err));
        } catch (...) {
            return 0;
        }
        if (m) {
            loaded_aot = true;
            try {
                wasm_runtime_unload(m);
            } catch (...) {
                return 0;
            }
        }
    }

    /* ---- Oracle: determinism / idempotence of the AOT loader. ----
     * Loading the exact same bytes twice must yield the same accept/reject
     * decision. A fix that leaves parser state or a bounds computation
     * dependent on prior reads (the kind of thing the over-read exposes)
     * can disagree between two identical loads. This is a relation true of
     * ANY correct loader implementation. */
    {
        std::vector<uint8_t> aot = build_aot_from_fuzz(data, size);
        char err2[128];
        err2[0] = '\0';
        WASMModuleCommon *m2 = NULL;
        try {
            m2 = wasm_runtime_load((uint8_t *)aot.data(), (uint32_t)aot.size(),
                                   err2, sizeof(err2));
        } catch (...) {
            return 0;
        }
        bool loaded_aot2 = (m2 != NULL);
        if (m2) {
            try {
                wasm_runtime_unload(m2);
            } catch (...) {
                return 0;
            }
        }
        if (loaded_aot != loaded_aot2) {
            fprintf(stderr,
                    "[oracle:aot-load-determinism] identical AOT bytes "
                    "produced different accept/reject results (%d vs %d)\n",
                    (int)loaded_aot, (int)loaded_aot2);
            std::abort();
        }
    }

    (void)loaded_raw;
    return 0;
}