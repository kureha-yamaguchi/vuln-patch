#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <vector>

/*
 * Route (H4 / AOT, new public entry point):
 *
 *   wasm_runtime_load_from_sections(section_list, is_aot=true, ...)
 *       -> aot_load_from_sections
 *           -> load_from_sections   (AOT)  [crash-frame region]
 *               -> load_* section readers over buf..buf+section_body_size
 *                   -> read_leb-equivalent helpers -> bh_leb_read  [root cause]
 *
 * This is distinct from wasm_runtime_load / wasm_runtime_load_ex: we build the
 * AOTSection list IN THE HARNESS and hand it to wasm_runtime_load_from_sections,
 * so create_sections() is bypassed and the section-body boundary logic is driven
 * directly. The fuzzer owns section_type and the raw section body bytes, so it
 * controls whether a LEB field inside a section body ends exactly at
 * buf + section_body_size (the off-by-one trigger in bh_leb_read).
 *
 * We rely only on functions / structs declared in wasm_runtime_common.h,
 * wasm_export.h, bh_read_file.h (the known-good include set). AOTSection and
 * wasm_runtime_load_from_sections are declared in wasm_runtime_common.h.
 */

extern "C" WASMModuleCommon *
wasm_runtime_load_from_sections(WASMSection *section_list, bool is_aot,
                                char *error_buf, uint32_t error_buf_size);

/* AOT section type constants (from aot_file_format); TARGET_INFO must be first. */
#ifndef AOT_SECTION_TYPE_TARGET_INFO
#define AOT_SECTION_TYPE_TARGET_INFO 0
#endif
#ifndef AOT_SECTION_TYPE_INIT_DATA
#define AOT_SECTION_TYPE_INIT_DATA 1
#endif
#ifndef AOT_SECTION_TYPE_TEXT
#define AOT_SECTION_TYPE_TEXT 2
#endif
#ifndef AOT_SECTION_TYPE_FUNCTION
#define AOT_SECTION_TYPE_FUNCTION 3
#endif
#ifndef AOT_SECTION_TYPE_EXPORT
#define AOT_SECTION_TYPE_EXPORT 4
#endif
#ifndef AOT_SECTION_TYPE_RELOCATION
#define AOT_SECTION_TYPE_RELOCATION 5
#endif
#ifndef AOT_SECTION_TYPE_CUSTOM
#define AOT_SECTION_TYPE_CUSTOM 6
#endif

static void
ensure_runtime_init()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_runtime_init();

    /*
     * Layout we carve from the fuzz input:
     *   [0]      : number of sections to build (clamped to a small cap)
     *   then, per section:
     *     [+0]   : section_type byte (fuzzer owns it; 0=TARGET_INFO etc.)
     *     [+1..2]: 16-bit body length (little-endian), fuzzer owns it
     *     [+3..] : that many bytes of section body (the LEB-bearing payload)
     *
     * We splice the remaining payload into section->section_body with
     * section_body_size set to exactly the number of bytes copied, so any LEB
     * field inside the body that terminates at body+size hits the off-by-one.
     */
    if (size < 4)
        return 0;

    const uint8_t *p = data;
    const uint8_t *end = data + size;

    uint32_t want = (uint32_t)(*p++) & 0x07; /* 0..7 sections */
    if (want == 0)
        want = 1;

    /* Keep allocations tracked so we can free them after the call returns
       (on failure the library frees nothing we allocated here). */
    std::vector<AOTSection *> owned_sections;
    std::vector<uint8_t *> owned_bodies;

    AOTSection *head = nullptr;
    AOTSection *tail = nullptr;

    for (uint32_t i = 0; i < want && p + 3 <= end; i++) {
        uint8_t stype = *p++;
        uint32_t blen = (uint32_t)p[0] | ((uint32_t)p[1] << 8);
        p += 2;

        uint32_t avail = (uint32_t)(end - p);
        if (blen > avail)
            blen = avail;

        /* Allocate the section descriptor and a body buffer sized EXACTLY to
           the bytes we copy, so section_body + section_body_size lands right
           after the last valid byte -- the boundary the root cause mishandles. */
        AOTSection *sec = (AOTSection *)calloc(1, sizeof(AOTSection));
        if (!sec)
            break;

        uint8_t *body = nullptr;
        if (blen > 0) {
            body = (uint8_t *)malloc(blen);
            if (!body) {
                free(sec);
                break;
            }
            memcpy(body, p, blen);
        }
        p += blen;

        sec->section_type = (int)(stype & 0xFF);
        sec->section_body = body;
        sec->section_body_size = blen;
        sec->next = nullptr;

        owned_sections.push_back(sec);
        if (body)
            owned_bodies.push_back(body);

        if (!head) {
            head = sec;
            tail = sec;
        }
        else {
            tail->next = sec;
            tail = sec;
        }
    }

    if (head) {
        char error_buf[128];
        error_buf[0] = '\0';
        WASMModuleCommon *module = wasm_runtime_load_from_sections(
            head, /* is_aot = */ true, error_buf, (uint32_t)sizeof(error_buf));
        if (module) {
            /* On success the library takes ownership of the section bodies
               (moved into the module). Do NOT free the bodies in that case;
               just unload the module which releases what it owns. */
            wasm_runtime_unload(module);
            /* Only the descriptor nodes we allocated may need freeing, but the
               loader may have consumed/linked them; to stay safe we leak the
               small descriptor structs here rather than risk a double free. */
        }
        else {
            /* Load failed: the library destroyed/consumed nothing it does not
               own. Free our own descriptors and bodies. Note load_from_sections
               for AOT may free text via destroy_sections on failure, but the
               descriptor structs and non-text bodies we allocated are ours. */
            for (uint8_t *b : owned_bodies)
                free(b);
            for (AOTSection *s : owned_sections)
                free(s);
        }
    }
    else {
        for (uint8_t *b : owned_bodies)
            free(b);
        for (AOTSection *s : owned_sections)
            free(s);
    }

    return 0;
}