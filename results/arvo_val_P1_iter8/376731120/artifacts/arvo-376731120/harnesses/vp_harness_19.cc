// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// H3 sibling harness: drive an AOT-format container through
// wasm_runtime_load_ex (via a LoadArgs that we set up) so the module routes to
// aot_load_from_aot_file -> load -> load_from_sections with over-sized section
// bodies. This opens a NEW ROUTE into the region by calling
// wasm_runtime_load_ex directly with wasm_binary_freeable=true (not used by the
// accepted set) and by constructing an AOT container in the harness so the
// fuzzer starts inside the AOT dialect. The controlling field -- a section's
// declared body size -- is carved from the fuzz bytes and handed to libFuzzer
// across its whole range (never clamped), so the same bound-trusting assumption
// (buf_end = section_body + section_body_size derived from a container size
// field rather than the true allocation) is exercised in the AOT loader.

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

/* AOT container constants, mirrored from core/iwasm/aot/aot_file_format /
 * aot_loader.c. These values are stable in the WAMR AOT format: a 4-byte magic
 * "\0aot" and a 4-byte version. We emit them so the loader takes the AOT
 * branch. If the running build uses a different AOT version, the fuzzer will
 * discover valid versions by mutating the version field we splice in. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

/* AOT section types (from aot_file_format) relevant to load_from_sections. */
#define AOT_SEC_TARGET_INFO 0
#define AOT_SEC_INIT_DATA 1
#define AOT_SEC_TEXT 2
#define AOT_SEC_FUNCTION 3
#define AOT_SEC_EXPORT 4
#define AOT_SEC_RELOCATION 5
#define AOT_SEC_CUSTOM 6

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

static void
put_u32le(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* create_sections reads each section as:
 *   uint32 section_type
 *   uint32 section_size
 *   <section_size bytes of body>
 * We emit that structure explicitly. The section_size we write for the
 * attacker-controlled section is carved from the fuzz bytes and may exceed the
 * number of body bytes actually present -> the over-sized-section condition. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size < 8)
        return 0;

    /* Carve control bytes from the head of the fuzz input. */
    const uint8_t *p = data;
    size_t remain = size;

    /* version override: let the fuzzer vary the AOT version so it can find a
     * version the build accepts without us guessing wrong. First byte selects
     * whether to use the compiled-in default or the fuzzed value. */
    uint32_t version = AOT_CURRENT_VERSION;
    if ((p[0] & 1) == 0) {
        /* use next 4 bytes (if available) as a raw version */
        if (remain >= 5) {
            version = (uint32_t)p[1] | ((uint32_t)p[2] << 8)
                      | ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24);
        }
    }

    /* target-info section type: the loader insists the FIRST section be
     * TARGET_INFO. Let the fuzzer sometimes break that order to probe the
     * section-order checks, but default to a well-formed first section so the
     * route reaches the over-sized body check often. */
    uint8_t order_bits = p[0];

    /* The attacker-controlled section type for the second (over-sized) body. */
    uint8_t attack_sec_type = (size >= 6) ? p[5] : AOT_SEC_FUNCTION;
    attack_sec_type = (uint8_t)(attack_sec_type % 7); /* 0..6 valid range */

    /* The declared (possibly over-sized) section_size: carve full 32 bits from
     * the fuzz bytes, DO NOT clamp -> this is the field whose trust is the root
     * cause. */
    uint32_t declared_size = 0;
    if (remain >= 10) {
        declared_size = (uint32_t)p[6] | ((uint32_t)p[7] << 8)
                        | ((uint32_t)p[8] << 16) | ((uint32_t)p[9] << 24);
    }

    /* Remaining bytes become the actual section body payload. */
    size_t body_off = 10;
    const uint8_t *body = (remain > body_off) ? p + body_off : p;
    size_t body_len = (remain > body_off) ? remain - body_off : 0;

    std::vector<uint8_t> aot;
    aot.reserve(size + 64);

    /* AOT header: magic + version */
    put_u32le(aot, (uint32_t)AOT_MAGIC_NUMBER);
    put_u32le(aot, version);

    /* First section: a (small, well-formed-ish) TARGET_INFO section so the
     * order check passes. We give it a tiny body carved from the fuzz tail so
     * the fuzzer still controls its contents. Occasionally scramble the order
     * to exercise the "invalid section order" path. */
    bool scramble_order = (order_bits & 2) != 0;

    uint8_t first_type = scramble_order ? attack_sec_type : AOT_SEC_TARGET_INFO;

    /* Emit the first section header. Use a small declared size matching a few
     * body bytes so create_sections can carve it from the buffer. */
    {
        uint32_t first_body_sz = 0;
        if (body_len >= 16)
            first_body_sz = 16;
        else
            first_body_sz = (uint32_t)body_len;

        put_u32le(aot, first_type);
        put_u32le(aot, first_body_sz);
        for (uint32_t i = 0; i < first_body_sz; i++)
            aot.push_back(body[i]);

        /* advance body cursor past what we consumed for the first section */
        body += first_body_sz;
        body_len -= first_body_sz;
    }

    /* Second section: the attacker-controlled one. Emit its header with the
     * DECLARED (possibly huge / over-sized) section_size, then append only the
     * actual remaining bytes. If declared_size > appended bytes, load_from_
     * sections computes buf_end = body + declared_size beyond the real
     * allocation -> the same bound-trusting assumption as the PoC, in the AOT
     * dialect. */
    put_u32le(aot, (uint32_t)attack_sec_type);
    put_u32le(aot, declared_size);
    for (size_t i = 0; i < body_len; i++)
        aot.push_back(body[i]);

    /* Drive the AOT container through wasm_runtime_load_ex with
     * wasm_binary_freeable = true, a mode not used by the accepted set, which
     * changes is_load_from_file_buf handling inside load_from_sections. */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = true;
    args.no_resolve = false;

    WASMModuleCommon *module = NULL;
    try {
        /* libfuzzer must not keep ownership; copy into a mutable buffer that we
         * own for the duration of the call. */
        std::vector<uint8_t> buf(aot.begin(), aot.end());
        char err[128];
        err[0] = 0;
        module = wasm_runtime_load_ex((uint8_t *)buf.data(),
                                      (uint32_t)buf.size(), &args, err,
                                      sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
            module = NULL;
        }
    }
    catch (...) {
        if (module)
            wasm_runtime_unload(module);
        return 0;
    }

    return 0;
}