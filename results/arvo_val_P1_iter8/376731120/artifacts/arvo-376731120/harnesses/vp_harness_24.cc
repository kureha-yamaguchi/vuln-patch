#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* Public-ish entry points in the AOT loader region. These are the uncovered
 * route-in functions; aot_load_from_sections is NOT called by any accepted
 * harness. */
extern "C" {

typedef struct AOTSection AOTSection;

/* create_sections: parses a flat AOT buffer into a linked AOTSection list. */
bool
create_sections(void *module, const uint8 *buf, uint32 size,
                AOTSection **p_section_list, char *error_buf,
                uint32 error_buf_size);

/* aot_load_from_sections: the uncovered route into load_from_sections. */
void *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32 error_buf_size);

void
aot_unload(void *module);

WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);
}

/* AOT container constants (stable magic/version header the loader checks). */
#define AOT_MAGIC_0 0x00
#define AOT_MAGIC_1 0x61 /* 'a' */
#define AOT_MAGIC_2 0x6f /* 'o' */
#define AOT_MAGIC_3 0x74 /* 't' */

/* AOT section type IDs (from aot_file_format). */
#define AOT_SEC_TARGET_INFO 0
#define AOT_SEC_FUNCTION 5

static bool g_inited = false;

static void
le32(std::vector<uint8_t> &v, uint32_t x)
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

    /* ---- ANCHOR: keep the reference harness's exact byte-to-API mapping. ----
     * The recorded PoC is a WASM bytecode module; feed it verbatim through
     * wasm_runtime_load so the seed still reproduces its path and the fuzzer
     * keeps the input shape meaningful. */
    {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *m = NULL;
        try {
            m = wasm_runtime_load((uint8 *)raw.data(), (uint32)size, nullptr, 0);
        } catch (...) {
            m = NULL;
        }
        if (m) {
            try {
                wasm_runtime_unload(m);
            } catch (...) {
            }
        }
    }

    /* ---- EXPLORE: new route via create_sections + aot_load_from_sections. ----
     * Build an AOT container in-harness: fixed magic/version, a TARGET_INFO
     * section (required first by load_from_sections' ordering check), then a
     * FUNCTION section whose declared section size is carved from the fuzz
     * bytes WITHOUT clamping. create_sections slices the flat buffer into an
     * AOTSection list, and aot_load_from_sections drives load_from_sections ->
     * load_function_section, where the over-declared size / LEB count fields
     * get read against a size-derived buf_end (H4 sibling site). */
    if (size >= 8) {
        /* Controlling fields carved from the fuzz input, given the full range. */
        uint32_t func_sec_declared = 0;
        func_sec_declared = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                            | ((uint32_t)data[2] << 16)
                            | ((uint32_t)data[3] << 24);

        /* Remaining fuzz bytes become the FUNCTION section body. */
        const uint8_t *body = data + 4;
        size_t body_avail = size - 4;

        std::vector<uint8_t> aot;
        aot.reserve(size + 64);

        /* AOT magic + version header. */
        aot.push_back(AOT_MAGIC_0);
        aot.push_back(AOT_MAGIC_1);
        aot.push_back(AOT_MAGIC_2);
        aot.push_back(AOT_MAGIC_3);
        /* version: create_sections only chops sections; the version check lives
         * in load(). aot_load_from_sections skips load()'s version check, so we
         * just need create_sections to read a 4-byte version slot. */
        le32(aot, 0x00000000);

        /* --- Section 1: TARGET_INFO (minimal, must come first). ---
         * create_sections layout per section: u32 type, u32 size, then body. */
        {
            /* A small but plausible target_info body. load_target_info_section
             * reads several fields; give it some zero bytes so it either fails
             * cleanly or proceeds. We keep it short; failure is fine, the point
             * is to open the route. */
            std::vector<uint8_t> ti;
            for (int i = 0; i < 24; i++)
                ti.push_back(0);
            le32(aot, (uint32_t)AOT_SEC_TARGET_INFO);
            le32(aot, (uint32_t)ti.size());
            aot.insert(aot.end(), ti.begin(), ti.end());
        }

        /* --- Section 2: FUNCTION with an attacker-declared size. ---
         * We provide an actual body sized to what we have, but tell
         * create_sections the section size is func_sec_declared. When that
         * declared size exceeds the true remaining buffer, create_sections
         * (or the subsequent load_function_section read) walks the same
         * size-trusting path as the original crash. */
        {
            le32(aot, (uint32_t)AOT_SEC_FUNCTION);
            le32(aot, func_sec_declared); /* carved, unclamped */
            /* Append whatever real body bytes we have; the declared size may be
             * larger than this, which is exactly the over-declared condition. */
            aot.insert(aot.end(), body, body + body_avail);
        }

        /* Need a real AOTModule-sized object for create_sections to populate.
         * We cannot see AOTModule's definition here, so we allocate a generous
         * zeroed buffer to act as the module struct. aot_load_from_sections
         * allocates its own module internally and only consumes the section
         * list, so we pass our created list to it. create_sections, however,
         * needs a module pointer; pass a zeroed scratch buffer large enough to
         * hold any plausible AOTModule header it touches during parsing. */
        static const size_t MODULE_SCRATCH = 8192;
        void *module_scratch = calloc(1, MODULE_SCRATCH);
        if (!module_scratch)
            return 0;

        AOTSection *section_list = NULL;
        char err[128];
        err[0] = '\0';

        bool ok = false;
        try {
            ok = create_sections(module_scratch, aot.data(),
                                 (uint32)aot.size(), &section_list, err,
                                 sizeof(err));
        } catch (...) {
            free(module_scratch);
            return 0;
        }

        if (ok && section_list) {
            void *aot_module = NULL;
            try {
                /* The uncovered route-in: drives load_from_sections ->
                 * load_function_section against the size-derived buf_end. */
                aot_module = aot_load_from_sections(section_list, err,
                                                    sizeof(err));
            } catch (...) {
                aot_module = NULL;
            }
            if (aot_module) {
                try {
                    aot_unload(aot_module);
                } catch (...) {
                }
            }
            /* aot_load_from_sections takes ownership of the section list on
             * success (sets module->code etc.) and destroys it on failure
             * internally, mirroring load(). Do not double-free it here. */
        }

        free(module_scratch);
    }

    return 0;
}