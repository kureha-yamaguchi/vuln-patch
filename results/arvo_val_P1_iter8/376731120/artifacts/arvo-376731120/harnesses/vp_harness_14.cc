#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include "wasm_c_api.h"

/* AOT container constants (match core/iwasm/aot/aot_file.h values used by the
 * loader's magic/version check). These are the fixed header bytes the AOT
 * branch in load() requires. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

static void
init_runtime_once()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

/* Build an AOT container in-memory whose section descriptors declare sizes that
 * can overrun the provided buffer. The fuzzer owns the section type / size
 * fields, so it can drive create_sections -> load_from_sections with an
 * inconsistent total size, exercising the AOT load() path (route-in through
 * the C-API validate / load entry points). */
static void
build_aot_container(std::vector<uint8_t> &out, const uint8_t *data, size_t size)
{
    /* header: magic(4) + version(4) */
    uint32_t magic = (uint32_t)AOT_MAGIC_NUMBER;
    uint32_t version = (uint32_t)AOT_CURRENT_VERSION;
    out.insert(out.end(), (uint8_t *)&magic, (uint8_t *)&magic + 4);
    out.insert(out.end(), (uint8_t *)&version, (uint8_t *)&version + 4);

    /* carve one or more section descriptors from the fuzz bytes:
     * each section in the AOT file format is: section_type(u32) +
     * section_size(u32) + body. We let the fuzzer provide type, a declared
     * size (which it may inflate past the real remaining bytes), and the body
     * bytes themselves. */
    size_t pos = 0;
    while (pos + 8 <= size) {
        uint32_t sec_type;
        uint32_t declared_size;
        memcpy(&sec_type, data + pos, 4);
        memcpy(&declared_size, data + pos + 4, 4);
        pos += 8;

        /* append the descriptor verbatim so create_sections sees the
         * fuzzer-controlled type and (possibly over-large) size */
        out.insert(out.end(), (uint8_t *)&sec_type, (uint8_t *)&sec_type + 4);
        out.insert(out.end(), (uint8_t *)&declared_size,
                   (uint8_t *)&declared_size + 4);

        /* append whatever body bytes remain (may be fewer than declared_size,
         * which is exactly the inconsistent-size condition we want) */
        size_t body_avail = size - pos;
        size_t body_take = body_avail;
        /* cap how much we actually copy to keep per-input work small, but do
         * NOT clamp declared_size itself */
        if (body_take > 4096)
            body_take = 4096;
        out.insert(out.end(), data + pos, data + pos + body_take);
        pos += body_take;

        if (pos >= size)
            break;
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    init_runtime_once();

    /* ---- NEW ROUTE: drive the raw fuzz bytes through the C-API validate /
     * module-new path (wasm_module_validate / wasm_module_new_ex), which no
     * accepted harness exercises with an AOT container. This re-parses the
     * same bytes via wasm_runtime_load_ex -> aot_load_from_aot_file -> load
     * when the AOT magic is present. ---- */
    {
        wasm_engine_t *engine = NULL;
        wasm_store_t *store = NULL;
        try {
            engine = wasm_engine_new();
        }
        catch (...) {
            engine = NULL;
        }
        if (engine) {
            try {
                store = wasm_store_new(engine);
            }
            catch (...) {
                store = NULL;
            }
        }

        if (store) {
            /* First feed the raw fuzz bytes (keeps the recorded PoC valid as a
             * seed: bytes passed through unchanged, no length prefix, no
             * re-encoding). */
            wasm_byte_vec_t binary;
            memset(&binary, 0, sizeof(binary));
            try {
                wasm_byte_vec_new_uninitialized(&binary, size);
                if (binary.data) {
                    memcpy(binary.data, data, size);
                    (void)wasm_module_validate(store, &binary);
                }
                wasm_byte_vec_delete(&binary);
            }
            catch (...) {
                /* fall through to cleanup */
            }
        }

        if (store) {
            try {
                wasm_store_delete(store);
            }
            catch (...) {
            }
        }
        if (engine) {
            try {
                wasm_engine_delete(engine);
            }
            catch (...) {
            }
        }
    }

    /* ---- ANCHOR + EXPLORE: build an AOT container whose section sizes may
     * overrun the buffer, then push it through the generic load path. This
     * drives load() / load_from_sections() with an inconsistent total size,
     * the H8 sibling of the recorded over-declared-size crash. ---- */
    {
        std::vector<uint8_t> container;
        try {
            build_aot_container(container, data, size);
        }
        catch (...) {
            return 0;
        }

        if (!container.empty()) {
            try {
                WASMModuleCommon *m = wasm_runtime_load(
                    (uint8_t *)container.data(), (uint32_t)container.size(),
                    nullptr, 0);
                if (m) {
                    wasm_runtime_unload(m);
                }
            }
            catch (...) {
                return 0;
            }
        }
    }

    return 0;
}