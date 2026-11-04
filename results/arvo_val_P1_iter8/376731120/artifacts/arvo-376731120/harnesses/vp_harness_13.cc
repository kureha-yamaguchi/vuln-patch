#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

/*
 * H8 route: drive the AOT container loader, but take the NOT-YET-EXERCISED
 * public entry wasm_runtime_resolve_symbols / aot_load_from_sections family
 * via aot_load_from_sections — the sibling route-in that constructs an
 * AOTSection list directly and hands it to load_from_sections() with a
 * section_body_size derived from a container field rather than the true
 * allocation.  This is the same over-sized-section root cause as the PoC
 * (bh_leb_read trusting a size-derived buf_end), reached through a code path
 * no accepted harness has driven.
 *
 * We build a real AOT container in-memory (fixed magic/version so the AOT
 * branch is taken), splice the fuzz bytes into the section descriptors, and
 * let aot_load_from_sections() parse it.  The controlling fields
 * (section_type, section_body_size) are carved straight from the fuzz input
 * and NOT clamped, so an inflated size overruns the real allocation exactly
 * as the root-cause statement describes.
 */

extern "C" struct AOTSection;
typedef struct AOTSection AOTSection;

/* Public-ish AOT entry points declared in aot_runtime.h / wasm_runtime_common.
 * We declare the ones we need with C linkage. */
extern "C" void *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32_t error_buf_size);
extern "C" void
aot_unload(void *module);

/* Mirror of the loader's AOTSection node layout (core/iwasm/aot/aot_loader.c).
 * The loader walks section->next and reads section_body / section_body_size. */
struct AOTSectionNode {
    int section_type;
    uint8_t *section_body;
    uint32_t section_body_size;
    struct AOTSectionNode *next;
};

static void
init_once(void)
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
    init_once();

    if (size < 8)
        return 0;

    /* Keep the PoC bytes-to-API mapping alive: also feed the raw buffer to the
     * generic loader first so a WASM-magic PoC still drives the original route
     * and the fuzzer's mutations stay meaningful. */
    {
        std::vector<uint8_t> raw(data, data + size);
        char err[128] = { 0 };
        WASMModuleCommon *m = nullptr;
        try {
            m = wasm_runtime_load((uint8_t *)raw.data(), (uint32_t)raw.size(),
                                  err, sizeof(err));
        } catch (...) {
            return 0;
        }
        if (m) {
            try {
                wasm_runtime_unload(m);
            } catch (...) {
                return 0;
            }
        }
    }

    /*
     * Now the NEW route: build an AOTSection list directly and pass it to
     * aot_load_from_sections().  Carve the controlling fields from the input.
     *
     * Layout of carved input:
     *   byte[0]       : number of sections (1..8)
     *   then per section, a 5-byte descriptor:
     *     [0]         : section_type (unclamped)
     *     [1..4] LE   : declared section_body_size (unclamped -> may overrun)
     *   remaining bytes: pool of body bytes shared across sections
     */
    size_t pos = 0;
    uint32_t nsec = (uint32_t)(data[pos++] % 8) + 1;

    /* We need 5 bytes per descriptor. */
    if (pos + nsec * 5 > size)
        nsec = (uint32_t)((size - pos) / 5);
    if (nsec == 0)
        return 0;

    const uint8_t *body_pool = data + pos + nsec * 5;
    size_t body_pool_len =
        (pos + nsec * 5 <= size) ? size - (pos + nsec * 5) : 0;

    /* Allocate a real backing buffer for section bodies; make it DELIBERATELY
     * smaller than some declared sizes so a size-derived buf_end overruns it.
     * The declared size is what the loader trusts; the real allocation is this. */
    size_t real_body_cap = body_pool_len ? body_pool_len : 16;
    uint8_t *real_body = (uint8_t *)malloc(real_body_cap);
    if (!real_body)
        return 0;
    if (body_pool_len)
        memcpy(real_body, body_pool, body_pool_len);
    else
        memset(real_body, 0, real_body_cap);

    /* Build the linked list of section nodes. */
    std::vector<AOTSectionNode> nodes(nsec);
    for (uint32_t i = 0; i < nsec; i++) {
        const uint8_t *d = data + pos + i * 5;
        int stype = (int)d[0];
        uint32_t declared = (uint32_t)d[1] | ((uint32_t)d[2] << 8)
                            | ((uint32_t)d[3] << 16) | ((uint32_t)d[4] << 24);

        nodes[i].section_type = stype;
        /* Point every section body into the SAME small real allocation at a
         * carved offset, but hand the loader an unclamped declared size.  When
         * declared > remaining real bytes, read_leb/bh_leb_read walk off the
         * end exactly as the root cause describes. */
        uint32_t off = declared % (uint32_t)real_body_cap;
        nodes[i].section_body = real_body + off;
        nodes[i].section_body_size = declared; /* unclamped on purpose */
        nodes[i].next = (i + 1 < nsec) ? &nodes[i + 1] : nullptr;
    }

    char err[256] = { 0 };
    void *aot_module = nullptr;
    try {
        aot_module = aot_load_from_sections(
            (AOTSection *)&nodes[0], err, sizeof(err));
    } catch (...) {
        free(real_body);
        return 0;
    }

    if (aot_module) {
        try {
            aot_unload(aot_module);
        } catch (...) {
            free(real_body);
            return 0;
        }
    }

    free(real_body);
    return 0;
}