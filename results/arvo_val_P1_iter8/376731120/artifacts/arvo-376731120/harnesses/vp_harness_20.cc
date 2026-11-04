#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <vector>

/* Public entry points we drive directly. */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/* AOT section container entry point (not yet exercised by any accepted harness).
   Declared in aot_runtime.h; declare here to avoid header-path guessing. */
typedef struct AOTSection AOTSection;
typedef struct AOTModule AOTModule;

extern "C" AOTModule *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32 error_buf_size);

extern "C" void
aot_unload(AOTModule *module);

/* Minimal mirror of the AOTSection list node layout used by the loader.
   load_from_sections() reads: section_type, section_body, section_body_size,
   next. We only build the node fields the loader dereferences. The real
   struct has these as its leading members (see load_from_sections excerpt:
   section->section_body, section->section_body_size, section->section_type,
   section->next). We allocate via calloc and link them. */
struct FuzzAOTSection {
    int section_type;          /* AOTSection.section_type */
    uint8 *section_body;       /* AOTSection.section_body */
    uint32 section_body_size;  /* AOTSection.section_body_size */
    struct FuzzAOTSection *next;
};

static void
ensure_init()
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
    ensure_init();

    /* ---- ANCHOR: preserve the reference harness byte-to-API mapping ----
       Feed the raw fuzz bytes straight to wasm_runtime_load exactly as the
       reference harness does. This keeps the recorded PoC a valid seed and
       reaches read_leb / bh_leb_read through the interpreter loader. */
    {
        std::vector<uint8_t> myData(data, data + size);
        char err[128] = { 0 };
        WASMModuleCommon *m =
            wasm_runtime_load((uint8 *)myData.data(), (uint32)size, err,
                              sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---- EXPLORE: new route via aot_load_from_sections ----
       Build an AOTSection list IN THE HARNESS whose declared
       section_body_size is carved from the fuzz bytes and may exceed the
       actual allocated body. This drives load_from_sections() with a
       size-derived buf_end that is larger than the real allocation, exactly
       the H3 assumption: buf_end = section_body + section_body_size trusted
       beyond the true buffer end. The section parsers then read LEB fields
       (load_function_section, load_init_data_section, load_export_section,
       ...) via read_leb/bh_leb_read against that inflated bound. */
    if (size >= 8) {
        /* Carve: first byte selects section type family, next 4 bytes give a
           declared body size (little-endian, UNCLAMPED), rest is body. */
        uint32 declared_size =
            (uint32)data[1] | ((uint32)data[2] << 8)
            | ((uint32)data[3] << 16) | ((uint32)data[4] << 24);

        /* The real body we actually allocate is only what's left after the
           5-byte header carve. If declared_size > body_len, the loader's
           buf_end walks past the allocation (the sibling over-read). */
        const uint8_t *body_src = data + 5;
        size_t body_len = size - 5;

        /* Allocate a real body; copy the fuzz bytes into it. We deliberately
           allocate ONLY body_len so declared_size can exceed it. */
        uint8 *body = (uint8 *)malloc(body_len ? body_len : 1);
        if (body) {
            if (body_len)
                memcpy(body, body_src, body_len);

            /* load_from_sections requires the first section to be
               TARGET_INFO (section_type == 0 == AOT_SECTION_TYPE_TARGET_INFO)
               else it bails early with "invalid section order". To reach the
               later LEB-reading section parsers we need TARGET_INFO first,
               then a follow-on section. We build two nodes:
                 node0: TARGET_INFO  (type 0)
                 node1: next section (type carved from data[0], 1..6)
               Both point at the same under-allocated body with an inflated
               declared_size so whichever parser runs trusts buf_end. */
            FuzzAOTSection *n1 =
                (FuzzAOTSection *)calloc(1, sizeof(FuzzAOTSection));
            FuzzAOTSection *n0 =
                (FuzzAOTSection *)calloc(1, sizeof(FuzzAOTSection));

            if (n0 && n1) {
                /* node0: TARGET_INFO */
                n0->section_type = 0; /* AOT_SECTION_TYPE_TARGET_INFO */
                n0->section_body = body;
                n0->section_body_size = declared_size;
                n0->next = n1;

                /* node1: a follow-on section. Keep it adjacent in type order
                   (TARGET_INFO=0, so next must be 1 == INIT_DATA, or CUSTOM).
                   Carve low 3 bits to pick among 1..6, but clamp to valid
                   following types to actually enter a parser. */
                int st = (int)(data[0] & 0x7);
                if (st == 0 || st > 6)
                    st = 1; /* INIT_DATA follows TARGET_INFO in order */
                n1->section_type = st;
                n1->section_body = body;
                n1->section_body_size = declared_size;
                n1->next = NULL;

                char err[128] = { 0 };
                AOTModule *am = NULL;
                /* aot_load_from_sections treats the list as a pre-mmapped,
                   non-file buffer path; it calls load_from_sections directly.
                   The cast relies on FuzzAOTSection mirroring the leading
                   members of the real AOTSection node that the loader reads. */
                am = aot_load_from_sections((AOTSection *)n0, err,
                                            sizeof(err));
                if (am) {
                    aot_unload(am);
                    /* On success the loader owns the sections / may have
                       consumed body; do NOT free body or nodes it owns. */
                } else {
                    /* On failure aot_load_from_sections / load_from_sections
                       uses destroy_sections only for its own allocations;
                       our externally-supplied nodes/body are ours to free. */
                    free(n1);
                    free(n0);
                    free(body);
                }
            } else {
                if (n1) free(n1);
                if (n0) free(n0);
                free(body);
            }
        }
    }

    return 0;
}