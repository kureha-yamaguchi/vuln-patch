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

/* Public entry used by the reference harness to anchor the PoC. */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/*
 * The AOT loader route-in. These symbols have C linkage in the project.
 * We forward-declare them with opaque pointer types so that we do not
 * depend on AOTModule / AOTSection being visible in this translation
 * unit (they are internal to aot_runtime.h / aot_loader internals).
 */
extern "C" void *
aot_load_from_sections(void *section_list, char *error_buf,
                       uint32 error_buf_size);

extern "C" void
aot_unload(void *module);

/*
 * Mirror of the internal AOTSection struct layout as read by
 * load_from_sections() in core/iwasm/aot/aot_loader.c:
 *   section_type, section_body_size, section_body, next
 * (field order taken from the fields the loader touches:
 *  section->section_type, section->section_body,
 *  section->section_body_size, section->next).
 *
 * The real definition (aot.h) is:
 *   typedef struct AOTSection {
 *       struct AOTSection *next;
 *       int section_type;
 *       uint8 *section_body;
 *       uint32 section_body_size;
 *   } AOTSection;
 */
typedef struct MyAOTSection {
    struct MyAOTSection *next;
    int section_type;
    uint8_t *section_body;
    uint32_t section_body_size;
} MyAOTSection;

/* AOT section type constants (from aot.h) */
#define MY_AOT_SECTION_TYPE_TARGET_INFO 0
#define MY_AOT_SECTION_TYPE_INIT_DATA 1
#define MY_AOT_SECTION_TYPE_TEXT 2
#define MY_AOT_SECTION_TYPE_FUNCTION 3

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

    /*
     * ANCHOR: feed the raw bytes to the interpreter loader exactly as the
     * reference harness does (no prefix, no re-encoding). The recorded PoC
     * triggers the known bh_leb_read overread here on the vulnerable build.
     */
    {
        std::vector<uint8_t> myData(data, data + size);
        WASMModuleCommon *module = wasm_runtime_load(
            (uint8 *)myData.data(), (uint32)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /*
     * EXPLORE (H5): drive the SAME fuzz bytes through the AOT
     * aot_load_from_sections() route. We build an AOTSection list whose
     * FUNCTION section body is carved directly from the fuzz input, and
     * whose section_body_size is ALSO fuzzer-controlled (carved from the
     * first bytes), so the loader's internal LEB-encoded counts can be
     * made to exceed the body bounds -- the same count-vs-body trust bug
     * reachable through a different entry point with a pre-built section
     * list (is_load_from_file_buf == false).
     *
     * We require a minimal TARGET_INFO section to satisfy the section-order
     * check in load_from_sections (first section must be TARGET_INFO).
     */
    if (size >= 4) {
        /*
         * Carve a fuzzer-controlled body size for the FUNCTION section from
         * the first two bytes, but cap it to the available payload so the
         * MEMORY we actually own is bounded. The INTERNAL counts inside the
         * body remain unbounded (carved by the loader from the body bytes),
         * which is where the sibling overread can manifest.
         */
        uint32_t declared = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8);

        /* payload = remainder of the fuzz input */
        const uint8_t *payload = data + 2;
        size_t payload_len = size - 2;

        /* Give the loader the whole payload range as the function section. */
        uint32_t func_body_size = (uint32_t)payload_len;

        /* Let the fuzzer also probe oversized declared sizes by occasionally
         * trusting its value when it is <= payload_len (so memory stays owned
         * by us) -- do not clamp it to a "safe" shape otherwise. */
        if (declared <= payload_len)
            func_body_size = declared;

        /* Minimal / possibly-empty target info body (fuzzer-independent). */
        static uint8_t ti_body[4] = { 0, 0, 0, 0 };

        /* Copy the function section body into our own buffer we own. */
        uint8_t *func_body = (uint8_t *)malloc(func_body_size ? func_body_size : 1);
        if (func_body) {
            if (func_body_size)
                memcpy(func_body, payload, func_body_size);

            MyAOTSection sec_func;
            sec_func.next = nullptr;
            sec_func.section_type = MY_AOT_SECTION_TYPE_FUNCTION;
            sec_func.section_body = func_body;
            sec_func.section_body_size = func_body_size;

            MyAOTSection sec_ti;
            sec_ti.next = &sec_func;
            sec_ti.section_type = MY_AOT_SECTION_TYPE_TARGET_INFO;
            sec_ti.section_body = ti_body;
            sec_ti.section_body_size = sizeof(ti_body);

            void *aot = aot_load_from_sections((void *)&sec_ti, nullptr, 0);
            if (aot) {
                aot_unload(aot);
            }

            free(func_body);
        }
    }

    return 0; /* Values other than 0 and -1 are reserved for future use. */
}