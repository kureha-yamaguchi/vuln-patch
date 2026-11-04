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

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* aot_load_from_sections() is exported by the AOT loader; bind it under a
 * private name so we don't depend on (or clash with) AOTModule's declaration.
 * It returns an AOTModule* which is also a WASMModuleCommon (module_type
 * header), so wasm_runtime_unload can release it. */
extern "C" void *
fuzz_aot_load_from_sections(AOTSection *section_list, char *error_buf,
                            uint32 error_buf_size)
    __asm__("aot_load_from_sections");

static void
put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)(v >> 8);
}

static void
put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

/* Build a TARGET_INFO section body matching the host so that
 * load_target_info_section passes and we get into INIT_DATA. */
static void
build_target_info(uint8_t *ti /* 48 bytes */)
{
    memset(ti, 0, 48);
    uint16_t bin_type = (sizeof(void *) == 8) ? 2 : 0; /* LE, bit width */
#if defined(__i386__)
    uint16_t e_machine = 3; /* EM_386 */
    const char *arch = "i386";
#elif defined(__aarch64__)
    uint16_t e_machine = 183; /* EM_AARCH64 */
    const char *arch = "aarch64v8";
#else
    uint16_t e_machine = 62; /* EM_X86_64 */
    const char *arch = "x86_64";
#endif
    put_u16(ti + 0, bin_type);
    put_u16(ti + 2, 0);         /* abi_type */
    put_u16(ti + 4, 1);         /* e_type: E_TYPE_REL */
    put_u16(ti + 6, e_machine); /* e_machine */
    put_u32(ti + 8, 1);         /* e_version: E_VERSION_CURRENT */
    put_u32(ti + 12, 0);        /* e_flags */
    /* feature_flags (8) @16, reserved (8) @24 already zero */
    strncpy((char *)ti + 32, arch, 16);
}

static bool g_inited = false;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* ---- New route: AOT loader from pre-built section list (H5) ----
     * TARGET_INFO (fixed, host-matching) -> INIT_DATA (fuzz bytes, exact-size
     * heap allocation so any LEB/count over-read hits a redzone) -> CUSTOM
     * (same fuzz bytes, reached only if INIT_DATA parses). No TEXT section so
     * the loader never adopts/unmaps our buffers. */
    if (Size > 0 && Size < (1u << 24)) {
        uint8_t *ti = (uint8_t *)malloc(48);
        uint8_t *init_data = (uint8_t *)malloc(Size);
        uint8_t *custom = (uint8_t *)malloc(Size);
        if (ti && init_data && custom) {
            build_target_info(ti);
            memcpy(init_data, Data, Size);
            memcpy(custom, Data, Size);

            AOTSection s_ti, s_init, s_custom;
            memset(&s_ti, 0, sizeof(s_ti));
            memset(&s_init, 0, sizeof(s_init));
            memset(&s_custom, 0, sizeof(s_custom));

            s_ti.section_type = 0; /* AOT_SECTION_TYPE_TARGET_INFO */
            s_ti.section_body = ti;
            s_ti.section_body_size = 48;
            s_ti.next = &s_init;

            s_init.section_type = 1; /* AOT_SECTION_TYPE_INIT_DATA */
            s_init.section_body = init_data;
            s_init.section_body_size = (uint32)Size;
            s_init.next = &s_custom;

            s_custom.section_type = 100; /* AOT_SECTION_TYPE_CUSTOM */
            s_custom.section_body = custom;
            s_custom.section_body_size = (uint32)Size;
            s_custom.next = NULL;

            char error_buf[128] = { 0 };
            void *aot_mod = fuzz_aot_load_from_sections(&s_ti, error_buf,
                                                        sizeof(error_buf));
            if (aot_mod) {
                wasm_runtime_unload((wasm_module_t)aot_mod);
            }
        }
        free(ti);
        free(init_data);
        free(custom);
    }

    /* ---- Anchor: same byte mapping as the reference harness ---- */
    std::vector<uint8_t> myData(Data, Data + Size);
    wasm_module_t module =
        wasm_runtime_load((uint8_t *)myData.data(), Size, nullptr, 0);
    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}