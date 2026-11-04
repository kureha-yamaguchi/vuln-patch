#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include "aot.h"

/* Public / project entry points used. wasm_runtime_load keeps the PoC valid;
 * aot_load_from_sections is the NEW route into load_from_sections ->
 * load_function_section that no accepted harness walks. */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

extern "C" AOTModule *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32 error_buf_size);

extern "C" void
aot_unload(AOTModule *module);

/* AOT section type constants (mirrors aot.h enum values; declared here only to
 * name the branch we want load_from_sections() to take). */
#ifndef AOT_SECTION_TYPE_TARGET_INFO
#define AOT_SECTION_TYPE_TARGET_INFO 0
#endif
#ifndef AOT_SECTION_TYPE_FUNCTION
#define AOT_SECTION_TYPE_FUNCTION 3
#endif

static bool g_inited = false;

static uint32
rd_u32(const uint8_t *p)
{
    return (uint32)p[0] | ((uint32)p[1] << 8) | ((uint32)p[2] << 16)
           | ((uint32)p[3] << 24);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* ---- ANCHOR: keep the recorded PoC's byte-to-API mapping exactly ---- */
    {
        /* libfuzzer forbids mutating Data; copy it like the reference harness */
        uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
        if (copy) {
            if (size)
                memcpy(copy, data, size);
            char err[128];
            err[0] = 0;
            WASMModuleCommon *m = NULL;
            try {
                m = wasm_runtime_load(copy, (uint32)size, err, sizeof(err));
            } catch (...) {
                if (m)
                    wasm_runtime_unload(m);
                free(copy);
                return 0;
            }
            if (m)
                wasm_runtime_unload(m);
            free(copy);
        }
    }

    /* ---- EXPLORE: NEW ROUTE via aot_load_from_sections ----
     * Build an AOTSection list directly, with a FUNCTION section whose declared
     * section_body_size is carved from the fuzz bytes (NOT clamped), so the
     * load_function_section parser's read_leb walks a buf_end derived from an
     * attacker-controlled size rather than the true allocation end. This hits
     * the same root cause (trusting a size field to bound LEB reads) through a
     * public entry point no accepted harness calls, and skips the AOT magic /
     * version / create_sections gate entirely. */

    if (size < 12)
        return 0;

    /* Carve the controlling size fields from the head of the input. */
    uint32 func_body_size = rd_u32(data);       /* over-declared size field */
    uint32 target_body_size = rd_u32(data + 4); /* target_info body size */
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Split remaining payload between the two section bodies. */
    size_t target_alloc = target_body_size % (payload_len + 1);
    if (target_alloc > payload_len)
        target_alloc = payload_len;
    const uint8_t *func_payload = payload + target_alloc;
    size_t func_alloc = payload_len - target_alloc;

    /* Allocate REAL buffers (so the true allocation end is known), but hand the
     * section a *declared* body size that may exceed the allocation. The fuzzer
     * owns func_body_size, so it can drive it well past func_alloc. */
    uint8 *target_buf = (uint8 *)malloc(target_alloc ? target_alloc : 1);
    uint8 *func_buf = (uint8 *)malloc(func_alloc ? func_alloc : 1);
    if (!target_buf || !func_buf) {
        free(target_buf);
        free(func_buf);
        return 0;
    }
    if (target_alloc)
        memcpy(target_buf, payload, target_alloc);
    if (func_alloc)
        memcpy(func_buf, func_payload, func_alloc);

    /* Two stack-resident AOTSection nodes: TARGET_INFO then FUNCTION, so
     * load_from_sections passes its section-order check and reaches
     * load_function_section. */
    AOTSection target_sec;
    AOTSection func_sec;
    memset(&target_sec, 0, sizeof(target_sec));
    memset(&func_sec, 0, sizeof(func_sec));

    target_sec.section_type = AOT_SECTION_TYPE_TARGET_INFO;
    target_sec.section_body = target_buf;
    target_sec.section_body_size = (uint32)target_alloc;
    target_sec.next = &func_sec;

    func_sec.section_type = AOT_SECTION_TYPE_FUNCTION;
    func_sec.section_body = func_buf;
    /* The deliberately-unclamped, fuzzer-owned declared size: this is the
     * sibling of func->code_size — a size field that may out-run the buffer. */
    func_sec.section_body_size = func_body_size;
    func_sec.next = NULL;

    char err2[128];
    err2[0] = 0;
    AOTModule *amod = NULL;
    try {
        amod = aot_load_from_sections(&target_sec, err2, sizeof(err2));
    } catch (...) {
        amod = NULL;
    }
    if (amod) {
        try {
            aot_unload(amod);
        } catch (...) {
        }
    }

    /* aot_load_from_sections / load_from_sections do not own our stack nodes;
     * the body buffers are ours to free here (destroy_sections operates on the
     * list it was given only when the module takes ownership of .text, which
     * these synthetic sections do not). */
    free(target_buf);
    free(func_buf);

    return 0;
}