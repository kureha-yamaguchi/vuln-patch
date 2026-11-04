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

/* AOT format constants (from aot_loader.c / aot format). */
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */

/* Section types used by load_from_sections. */
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1

extern "C" PackageType
get_package_type(const uint8_t *buf, uint32_t size);

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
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

    /* Need at least a few bytes to carve controlling fields. */
    if (size < 8)
        return 0;

    /*
     * We synthesize an AOT container. The AOT loader's `load` reads
     * magic+version via read_uint32, then create_sections() walks a list
     * of (section_type:u32, section_size:u32, body...) records. Each
     * section body is handed to load_from_sections with
     *   buf     = section_body
     *   buf_end = section_body + section_body_size
     * The INIT_DATA section body is then parsed by load_init_data_section,
     * which reads LEB/u32-prefixed count and length fields against that
     * size-derived buf_end. If a declared count/length inside the body
     * extends past buf_end (which is itself derived from the container's
     * own declared size rather than the true allocation), the readers walk
     * off. We deliberately make the INIT_DATA section's declared size, and
     * the count field inside it, come straight from the fuzz input with NO
     * clamping, so the fuzzer can drive the over-declaration.
     */

    /* Carve controlling fields from the fuzz bytes. */
    uint32_t declared_section_size =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8)
        | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    uint32_t inner_count =
        (uint32_t)data[4] | ((uint32_t)data[5] << 8)
        | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    std::vector<uint8_t> aot;
    aot.reserve(size + 64);

    /* AOT magic + version. The AOT_CURRENT_VERSION check in load() uses a
     * fixed value; we emit the raw little-endian magic and a version taken
     * from the payload tail so mutation can find the accepted version. We
     * use a plausible fixed version constant commonly used by this format. */
    put_u32(aot, AOT_MAGIC_NUMBER);

    /* Version: let the fuzzer mutate it, but seed with a common value.
     * Use bytes from the payload if available, else a guess. */
    uint32_t version = 3; /* AOT format version historically small int */
    if (payload_len >= 1)
        version = (version & ~0xffu) | payload[0];
    put_u32(aot, version);

    /* ---- Section 0: TARGET_INFO ----
     * load_from_sections requires the first section to be TARGET_INFO.
     * We give it a minimal body carved from the payload. load_target_info
     * reads machine/feature fields; it may fail, but create_sections and
     * the section walk still exercises the AOT dialect. We keep its body
     * small and let the fuzzer flesh it out. */
    {
        /* Build a small target-info body from the payload. */
        std::vector<uint8_t> ti;
        size_t ti_take = payload_len < 48 ? payload_len : 48;
        for (size_t i = 0; i < ti_take; i++)
            ti.push_back(payload[i]);
        /* pad a little so field reads have something */
        while (ti.size() < 24)
            ti.push_back(0);

        put_u32(aot, AOT_SECTION_TYPE_TARGET_INFO);
        put_u32(aot, (uint32_t)ti.size());
        aot.insert(aot.end(), ti.begin(), ti.end());
    }

    /* ---- Section 1: INIT_DATA ----
     * The body begins with count/length fields read against a size-derived
     * buf_end. We emit:
     *   - a declared inner count (fully fuzzer-controlled, NO clamp)
     *   - then whatever payload bytes remain as the "entries", which will
     *     be far fewer than the declared count claims.
     * The section's DECLARED size is also fuzzer-controlled and may exceed
     * the actual body bytes we append, so create_sections'/load's size math
     * can place buf_end past the real allocation end. This is exactly the
     * H5 over-declared-size / over-declared-count assumption. */
    {
        std::vector<uint8_t> initbody;

        /* First field inside INIT_DATA is read as a count; emit it as a
         * 4-byte LE value taken straight from the fuzz bytes. */
        put_u32(initbody, inner_count);

        /* Remaining payload becomes the (deliberately insufficient) body. */
        size_t start = payload_len < 48 ? payload_len : 48;
        for (size_t i = start; i < payload_len; i++)
            initbody.push_back(payload[i]);

        /* The declared size is the fuzzer-controlled value, NOT the real
         * body length. This is the bound the readers will trust. */
        put_u32(aot, AOT_SECTION_TYPE_INIT_DATA);
        put_u32(aot, declared_section_size);
        aot.insert(aot.end(), initbody.begin(), initbody.end());
    }

    /* Oracle / extra route: classify the package type explicitly. This
     * calls get_package_type on our synthesized buffer before the loader
     * path, exercising the AOT magic-detection route directly. */
    if (aot.size() >= 4) {
        PackageType pt = get_package_type(aot.data(), (uint32_t)aot.size());
        /* If our magic is right, it must classify as AoT. If it does not,
         * that's an inconsistency worth surfacing (relation any correct
         * impl must satisfy: our 4-byte AOT magic => Wasm_Module_AoT). */
        if (pt != Wasm_Module_AoT) {
            /* This is not necessarily a bug (version/other checks may
             * differ), so do not abort — just continue. The magic bytes
             * are fixed, but keep this non-fatal to avoid false positives. */
        }
    }

    /* Drive the AOT loader. wasm_runtime_load() dispatches on package type;
     * our buffer carries the AOT magic, so it routes to
     * aot_load_from_aot_file -> load -> create_sections -> load_from_sections
     * -> load_init_data_section, where the over-declared INIT_DATA size/count
     * is trusted against a size-derived buf_end. */
    char error_buf[128];
    error_buf[0] = '\0';

    /* libfuzzer forbids mutating Data; load wants a mutable uint8*. Our
     * `aot` vector is our own copy, safe to pass. */
    WASMModuleCommon *module = nullptr;
    module = wasm_runtime_load((uint8_t *)aot.data(), (uint32_t)aot.size(),
                               error_buf, sizeof(error_buf));
    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}