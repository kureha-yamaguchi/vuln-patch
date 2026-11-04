#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* AOT loader internals we need to build a section list. The public entry
 * aot_load_from_sections() consumes an AOTSection linked list. We declare the
 * minimal pieces here from the project's own definitions. */
extern "C" {

/* Section type constants mirror core/iwasm/aot/aot_file_format / aot_runtime.
 * We re-declare only the integer values used; the struct layout matches the
 * AOTSection declared in the project headers pulled in transitively. */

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

/* Mirror of the project's AOTSection node. aot_load_from_sections() walks a
 * singly-linked list with these fields (see load_from_sections in
 * core/iwasm/aot/aot_loader.c, which reads section_type, section_body,
 * section_body_size and ->next). */
typedef struct FuzzAOTSection {
    int section_type;
    uint8_t *section_body;
    uint32_t section_body_size;
    struct FuzzAOTSection *next;
} FuzzAOTSection;

/* Public AOT loader entry point from core/iwasm/aot/aot_loader.c:3961 */
struct AOTModule;
AOTModule *
aot_load_from_sections(FuzzAOTSection *section_list, char *error_buf,
                       uint32_t error_buf_size);

void
aot_unload(AOTModule *module);

} // extern "C"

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

    if (size < 2)
        return 0;

    /* Carve a control byte selecting which section_type the FUNCTION-like
     * body is tagged with, and let the fuzzer own the body bytes/size.
     *
     * Route: build an AOTSection list where a section's internal LEB-encoded
     * counts can exceed the section_body_size we declare. load_from_sections
     * uses buf_end = body + body_size, then the per-section loaders read
     * LEB counts bounded by that end but index/trust those counts; a short
     * body with a large count drives read_leb / bh_leb_read past the body.
     *
     * We feed the TARGET_INFO section first (load_from_sections requires the
     * first section to be AOT_SECTION_TYPE_TARGET_INFO), then a second
     * section whose type is chosen by the fuzzer so different per-section
     * loaders get exercised. The body of the second section is the fuzz
     * payload, and we deliberately let the declared size be SMALLER than the
     * real buffer in some cases so the count-vs-body overread is reachable. */

    const uint8_t ctrl = data[0];
    const uint8_t size_ctrl = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    if (payload_len == 0)
        return 0;

    /* Copy payload into an owned buffer (library may read it in place). */
    std::vector<uint8_t> body(payload, payload + payload_len);

    /* Minimal target-info body: the real loader reads several LEB fields from
     * it; give it some fuzz-controlled bytes too so we don't always fail at
     * the very first section. Reuse the tail of the payload. */
    std::vector<uint8_t> tinfo(payload, payload + payload_len);

    /* Declared body size for the second section: let the fuzzer shrink it
     * below the real buffer length. This is the crux of the root cause:
     * section_body_size (declared) < actual content read via LEB counts. */
    uint32_t declared = (uint32_t)payload_len;
    /* size_ctrl lets the fuzzer pick a smaller declared size, down to 1,
     * so internal counts/opcodes run past the declared end. Do NOT clamp to
     * a "safe" value. */
    if (size_ctrl != 0) {
        uint32_t shrink = (uint32_t)(size_ctrl % (payload_len + 1));
        if (shrink < declared)
            declared = declared - shrink;
        if (declared == 0)
            declared = 1;
    }

    /* Choose second section type from the control byte among the per-section
     * loaders reachable right after TARGET_INFO; load_from_sections enforces
     * ascending section order, so the only immediately-legal next type is
     * INIT_DATA (TARGET_INFO + 1). Other orderings are rejected early, which
     * is fine — the fuzzer will learn. But we still vary it to open routes. */
    FuzzAOTSection sec_second;
    memset(&sec_second, 0, sizeof(sec_second));
    sec_second.section_type =
        (int)(AOT_SECTION_TYPE_INIT_DATA + (ctrl % 4)); /* 1..4 */
    sec_second.section_body = body.data();
    sec_second.section_body_size = declared;
    sec_second.next = nullptr;

    FuzzAOTSection sec_target;
    memset(&sec_target, 0, sizeof(sec_target));
    sec_target.section_type = AOT_SECTION_TYPE_TARGET_INFO;
    sec_target.section_body = tinfo.data();
    sec_target.section_body_size = (uint32_t)tinfo.size();
    sec_target.next = &sec_second;

    char error_buf[128];
    error_buf[0] = '\0';

    /* Drive the pre-built section list through the AOT loader entry point —
     * a route no accepted harness has taken (aot_load_from_sections), which
     * reaches load_from_sections -> load_function_section/load_init_data_section
     * -> read_leb -> bh_leb_read with is_load_from_file_buf = false. */
    AOTModule *module =
        aot_load_from_sections(&sec_target, error_buf, sizeof(error_buf));

    if (module) {
        aot_unload(module);
    }

    return 0;
}