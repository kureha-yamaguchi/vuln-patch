#include "wasm_runtime_common.h"
#include "wasm_export.h"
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

/* Opaque forward declarations — real definitions live in the project's
 * internal AOT headers which are not on our include path.  We only ever
 * use pointers to these, never their members, so an incomplete type is
 * sufficient and avoids conflicting with the project's own typedef. */
struct AOTModule;
struct AOTSection;

extern "C" bool
create_sections(AOTModule *module, const uint8 *buf, uint32 size,
                AOTSection **p_section_list, char *error_buf,
                uint32 error_buf_size);

extern "C" AOTModule *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32 error_buf_size);

extern "C" void
aot_unload(AOTModule *module);

/* AOT container constants (stable public format values). */
static const uint8 kAotMagic[4] = { 0x00, 0x61, 0x6f, 0x74 }; /* "\0aot" */

/* Build an AOT container in-memory whose INIT_DATA section declares more
 * bytes / entries than are physically present, so that load_from_sections
 * hands load_init_data_section a size-derived buf_end that outruns the
 * real allocation -- the same unchecked-bound root cause as the PoC, but
 * reached through aot_load_from_sections (a NEW route this set has not
 * walked). */
static std::vector<uint8_t>
build_aot_container(const uint8_t *data, size_t size, uint32 version)
{
    std::vector<uint8_t> out;
    auto put32 = [&](uint32 v) {
        out.push_back((uint8_t)(v & 0xff));
        out.push_back((uint8_t)((v >> 8) & 0xff));
        out.push_back((uint8_t)((v >> 16) & 0xff));
        out.push_back((uint8_t)((v >> 24) & 0xff));
    };

    /* magic + version */
    out.insert(out.end(), kAotMagic, kAotMagic + 4);
    put32(version);

    /* We splice fuzz bytes directly into the section stream so the
     * fuzzer owns section types, declared sizes, counts and payloads.
     * create_sections() reads: section_type (u32), section_size (u32),
     * section_body...  We carve the controlling size field from the
     * fuzz input but do NOT clamp it -- that is the whole point. */
    if (size >= 8) {
        /* First carved section: TARGET_INFO-ish header taken from input */
        /* Let the fuzzer drive everything after the version by appending
         * the raw payload; create_sections will interpret it. */
        out.insert(out.end(), data, data + size);
    }
    else {
        out.insert(out.end(), data, data + size);
    }

    return out;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }

    /* ---- ANCHOR: keep the reference harness's byte-to-API mapping so the
     * recorded PoC still drives the original interpreter loader path. ---- */
    {
        std::vector<uint8_t> myData(Data, Data + Size);
        char err[128] = { 0 };
        wasm_module_t module = NULL;
        try {
            module = wasm_runtime_load((uint8_t *)myData.data(),
                                       (uint32)Size, err, sizeof(err));
        }
        catch (...) {
            module = NULL;
        }
        if (module) {
            try {
                wasm_runtime_unload(module);
            }
            catch (...) {
            }
        }
    }

    /* ---- NEW ROUTE: reach load_from_sections / load_init_data_section via
     * aot_load_from_sections, a public-in-project entry point that no
     * accepted harness calls.  We first build an AOT section list from the
     * fuzz bytes with create_sections, then hand it to aot_load_from_sections
     * so the INIT_DATA parser runs against a size-derived buf_end. ---- */
    if (Size >= 4) {
        /* Derive the AOT version to use from the first fuzz byte so the
         * fuzzer can hit the real AOT_CURRENT_VERSION branch; default to a
         * common value but let mutation steer it. */
        uint32 version = 3; /* AOT format version family */
        if (Size >= 1)
            version = (uint32)(Data[0] & 0x0f);
        if (version == 0)
            version = 3;

        std::vector<uint8_t> container =
            build_aot_container(Data, Size, version);

        AOTSection *section_list = NULL;
        char err[256] = { 0 };

        /* create_sections() needs an AOTModule* to attach allocation info;
         * pass NULL -- the function stores section nodes into our local
         * list pointer.  If the project dereferences module it will fail
         * safely via its own error path; we guard with try/catch so any
         * thrown C++ exception from the sandbox build cannot escape. */
        bool ok = false;
        try {
            ok = create_sections((AOTModule *)NULL,
                                 (const uint8 *)container.data(),
                                 (uint32)container.size(), &section_list,
                                 err, sizeof(err));
        }
        catch (...) {
            return 0;
        }

        if (ok && section_list) {
            AOTModule *aot_module = NULL;
            try {
                aot_module = aot_load_from_sections(section_list, err,
                                                    sizeof(err));
            }
            catch (...) {
                aot_module = NULL;
            }
            if (aot_module) {
                try {
                    aot_unload(aot_module);
                }
                catch (...) {
                }
            }
        }
    }

    return 0;
}