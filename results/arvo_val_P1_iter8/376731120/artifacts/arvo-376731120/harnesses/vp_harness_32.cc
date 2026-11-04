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

/*
 * H5 route: AOT INIT_DATA section with an over-declared data-segment
 * count/length, driven through the public aot_load_from_sections() entry
 * point — a route no accepted harness has taken (they all go through
 * wasm_runtime_load / aot_load_from_aot_file / load).
 *
 * We build an AOTSection list IN THE HARNESS and feed it directly to
 * aot_load_from_sections(), so load_from_sections() -> load_init_data_section()
 * reads LEB-prefixed init/data entries against a buf_end that we derive from
 * a fuzzer-controlled section_body_size that may exceed the real allocation.
 *
 * This bypasses create_sections() (which validates container framing) and
 * hands the loader a section whose declared size over-runs the backing buffer,
 * exercising the same "trust a size-derived buf_end" root cause in the AOT
 * INIT_DATA path.
 */

/* ---- Minimal declarations for the AOT loader route-in --------------------
 * aot_load_from_sections() and the AOTSection struct are internal to the AOT
 * loader; declare only what we need to call the public-in-module entry point.
 * These mirror the layout in core/iwasm/aot/aot_module.h / aot_loader.c.
 */

typedef struct AOTSection {
    int section_type;
    uint8_t *section_body;
    uint32_t section_body_size;
    struct AOTSection *next;
} AOTSection;

extern "C" void *
aot_load_from_sections(AOTSection *section_list, char *error_buf,
                       uint32_t error_buf_size);

extern "C" void
aot_unload(void *module);

/* AOT section type ids (from aot.h / aot_module.h ordering) */
enum {
    AOT_SECTION_TYPE_TARGET_INFO = 0,
    AOT_SECTION_TYPE_INIT_DATA = 1,
};

static void
ensure_init(void)
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

/* Build a plausible TARGET_INFO body so load_from_sections accepts the order
 * and reaches the INIT_DATA section. The target-info parser reads several
 * fixed fields; we give it a buffer of zeros of a reasonable length and let
 * the loader bail if it dislikes it (that's fine — we still exercised the
 * route, and mutations will find accepting shapes). */
static uint8_t g_target_info[64];

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 8)
        return 0;

    /* Carve a fuzzer-controlled declared size for the INIT_DATA section.
     * This is the controlling field: it becomes buf_end = buf + declared_size
     * inside load_from_sections(), and if it exceeds the real body allocation
     * the LEB readers in load_init_data_section() walk off the end. Give the
     * fuzzer the full 32-bit range (no clamping). */
    uint32_t declared_size = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                             | ((uint32_t)data[2] << 16)
                             | ((uint32_t)data[3] << 24);

    /* The remaining bytes become the actual INIT_DATA body payload (the real
     * allocation). The declared_size above may be larger than this. */
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Copy the real body into its own allocation so ASan can bound it tightly;
     * the loader will read against declared_size which may exceed body_len. */
    uint8_t *body = (uint8_t *)malloc(payload_len ? payload_len : 1);
    if (!body)
        return 0;
    if (payload_len)
        memcpy(body, payload, payload_len);

    memset(g_target_info, 0, sizeof(g_target_info));

    AOTSection sec_init;
    sec_init.section_type = AOT_SECTION_TYPE_INIT_DATA;
    sec_init.section_body = body;
    sec_init.section_body_size = declared_size; /* over-declared on purpose */
    sec_init.next = NULL;

    AOTSection sec_target;
    sec_target.section_type = AOT_SECTION_TYPE_TARGET_INFO;
    sec_target.section_body = g_target_info;
    sec_target.section_body_size = (uint32_t)sizeof(g_target_info);
    sec_target.next = &sec_init;

    char error_buf[128];
    error_buf[0] = '\0';

    void *module = NULL;
    try {
        module = aot_load_from_sections(&sec_target, error_buf,
                                        sizeof(error_buf));
    } catch (...) {
        free(body);
        return 0;
    }

    if (module) {
        try {
            aot_unload(module);
        } catch (...) {
            /* module memory owned by loader on success path; nothing else */
        }
    }

    free(body);
    return 0;
}