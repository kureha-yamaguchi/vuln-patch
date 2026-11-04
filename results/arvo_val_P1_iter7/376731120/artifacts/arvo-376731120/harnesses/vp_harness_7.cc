// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

using namespace std;

/* ---- public / route-in entry points we drive ---- */

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/* AOTSection list route-in (H5). We only need the minimal shape of the
 * AOTSection struct: it is a singly-linked list of raw section bodies.
 * We forward-declare a compatible layout; aot_load_from_sections walks
 * ->next, ->section_type, ->section_body, ->section_body_size. These field
 * names and the function signature are taken from aot_loader.c as shown in
 * the brief. */
typedef struct AOTSection {
    int section_type;
    uint8 *section_body;
    uint32 section_body_size;
    struct AOTSection *next;
} AOTSection;

extern "C" AOTModule *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32 error_buf_size);

extern "C" void
aot_unload(AOTModule *module);

/* AOT section type numbering used by the aot loader dispatch. */
enum {
    AOT_SECTION_TYPE_TARGET_INFO = 0,
    AOT_SECTION_TYPE_INIT_DATA = 1,
    AOT_SECTION_TYPE_TEXT = 2,
    AOT_SECTION_TYPE_FUNCTION = 3,
    AOT_SECTION_TYPE_EXPORT = 4,
    AOT_SECTION_TYPE_RELOCATION = 5,
    AOT_SECTION_TYPE_CUSTOM = 6,
};

static bool g_inited = false;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* ---------------------------------------------------------------
     * ANCHOR: feed the PoC bytes to wasm_runtime_load exactly as the
     * reference harness does (copy the buffer, same (data,size) mapping,
     * no prefix consumed, no re-encoding). This preserves the recorded
     * PoC as a valid crashing seed for the known site.
     * --------------------------------------------------------------- */
    {
        std::vector<uint8_t> myData(data, data + size);
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /* ---------------------------------------------------------------
     * EXPLORE (H5): open the AOT pre-built section-list route into
     * load_from_sections -> load_function_section -> LEB reads.
     *
     * We build an AOTSection chain directly from the fuzz bytes so the
     * fuzzer starts inside the AOT dialect rather than having to discover
     * the file framing. The loader requires the first section to be a
     * TARGET_INFO section and subsequent section types to increase by one
     * (or be CUSTOM). We therefore emit, in order:
     *   TARGET_INFO, INIT_DATA, FUNCTION
     * and let the fuzzer own the FUNCTION body contents and sizes, so the
     * internal LEB counts can exceed the section body (the same
     * count-vs-body trust bug as the PoC, reached via a different entry).
     *
     * The controlling field (the FUNCTION section body size vs its
     * internal counts) is carved from the fuzz bytes WITHOUT clamping.
     * --------------------------------------------------------------- */
    if (size >= 8) {
        /* Carve three independent slices for the three sections.
         * Use the first few bytes to pick split points; give libFuzzer
         * the whole range (no clamp to "safe" values). */
        uint32 off = 0;

        /* split selectors */
        uint32 s0 = data[0];
        uint32 s1 = data[1];
        /* declared body sizes (may be larger than the actual slice -> the
         * bug: loader trusts counts/sizes beyond the real buffer end) */
        uint32 decl_func_size =
            (uint32)data[2] | ((uint32)data[3] << 8);

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        /* carve target_info slice */
        size_t ti_len = (payload_len == 0) ? 0 : (s0 % (payload_len + 1));
        const uint8_t *ti_buf = payload + off;
        off += (uint32)ti_len;
        if (off > payload_len)
            off = (uint32)payload_len;

        /* carve init_data slice */
        size_t remain1 = payload_len - off;
        size_t id_len = (remain1 == 0) ? 0 : (s1 % (remain1 + 1));
        const uint8_t *id_buf = payload + off;
        off += (uint32)id_len;
        if (off > payload_len)
            off = (uint32)payload_len;

        /* remaining bytes become the FUNCTION section body. Its declared
         * size is taken from decl_func_size (fuzzer-controlled, NOT
         * clamped to the real remaining length) so the internal counts
         * can run past the body — the root-cause condition. */
        const uint8_t *fn_buf = payload + off;
        size_t fn_actual = payload_len - off;
        (void)fn_actual;

        /* Build mutable copies the loader may read through. We allocate at
         * least 1 byte so the pointers are valid; the declared size is the
         * one the loader trusts. */
        std::vector<uint8_t> ti_copy(ti_buf, ti_buf + ti_len);
        std::vector<uint8_t> id_copy(id_buf, id_buf + id_len);
        std::vector<uint8_t> fn_copy(fn_buf, payload + payload_len);
        if (ti_copy.empty()) ti_copy.push_back(0);
        if (id_copy.empty()) id_copy.push_back(0);
        if (fn_copy.empty()) fn_copy.push_back(0);

        AOTSection sec_fn;
        memset(&sec_fn, 0, sizeof(sec_fn));
        sec_fn.section_type = AOT_SECTION_TYPE_FUNCTION;
        sec_fn.section_body = fn_copy.data();
        /* fuzzer-controlled declared size; may exceed fn_copy.size() */
        sec_fn.section_body_size = decl_func_size;
        sec_fn.next = nullptr;

        AOTSection sec_id;
        memset(&sec_id, 0, sizeof(sec_id));
        sec_id.section_type = AOT_SECTION_TYPE_INIT_DATA;
        sec_id.section_body = id_copy.data();
        sec_id.section_body_size = (uint32)id_copy.size();
        sec_id.next = &sec_fn;

        AOTSection sec_ti;
        memset(&sec_ti, 0, sizeof(sec_ti));
        sec_ti.section_type = AOT_SECTION_TYPE_TARGET_INFO;
        sec_ti.section_body = ti_copy.data();
        sec_ti.section_body_size = (uint32)ti_copy.size();
        sec_ti.next = &sec_id;

        /* Drive the AOT section-list loader. aot_load_from_sections calls
         * load_from_sections with is_load_from_file_buf = false. If it
         * returns a module, unload it; on failure it owns nothing we must
         * free (we built the section list on the stack and own the body
         * buffers via the vectors, which free themselves). */
        AOTModule *aot = aot_load_from_sections(&sec_ti, nullptr, 0);
        if (aot) {
            aot_unload(aot);
        }
    }

    return 0;
}