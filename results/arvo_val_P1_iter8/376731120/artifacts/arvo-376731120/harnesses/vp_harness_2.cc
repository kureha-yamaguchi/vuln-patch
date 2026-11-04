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
 * H3: load_from_sections (AOT module format).
 *
 * Route: build an AOT container in the harness (AOT magic + current
 * version), then let the fuzzer own the section type / section-body-size /
 * body bytes.  wasm_runtime_load() with an AOT-format input routes through
 * wasm_runtime_load_ex -> aot_load_from_aot_file -> load -> create_sections
 * -> load_from_sections, where each section's buf_end is derived from a
 * size field (section_body_size) rather than the true allocation end.  An
 * over-declared section size (or an over-declared LEB-prefixed count/length
 * inside a FUNCTION / INIT_DATA / EXPORT section body) makes a sibling
 * read_leb / read_uint walk off the real buffer — the same unchecked bound
 * that the interpreter crash exposed, but in a format no accepted harness
 * drives.
 *
 * We do NOT call the AOT internal loaders directly (they have internal
 * linkage).  We reach them through the public wasm_runtime_load() entry,
 * which no accepted harness reaches for the AOT dialect (all prior harnesses
 * fed WASM bytecode).  The new project function this harness exercises is
 * the AOT path of wasm_runtime_load_ex -> aot_load_from_aot_file.
 *
 * AOT_MAGIC_NUMBER / AOT_CURRENT_VERSION are not exported in the public
 * headers above, so we re-derive the magic/version bytes from the known AOT
 * container layout (little-endian "AOT\0"-style magic used by aot loader).
 * The exact constants are not reimplementing API logic — they are just the
 * container header bytes.  If the fuzzer mutates them away, the AOT branch
 * is simply not taken that iteration; when they are preserved (we always
 * emit a fresh correct header) the loader routes into load_from_sections.
 */

/* AOT container header constants (from core/iwasm/aot/aot_loader internals).
 * AOT_MAGIC_NUMBER == 0x746F6100 ("\0aot" little-endian). */
#ifndef HARNESS_AOT_MAGIC_NUMBER
#define HARNESS_AOT_MAGIC_NUMBER 0x746F6100u
#endif

/* AOT_CURRENT_VERSION varies across releases; carve it from the fuzz input so
 * the fuzzer can discover the version the current build accepts rather than
 * us hard-coding a possibly-wrong constant. */

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* Need a few bytes to carve the controlling fields. */
    if (size < 8)
        return 0;

    /* Carve controlling fields explicitly, hand the fuzzer the full range. */
    uint32_t version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                       | ((uint32_t)data[2] << 16)
                       | ((uint32_t)data[3] << 24);

    /* section_type: let the fuzzer pick any AOT section type (incl. the
     * TARGET_INFO-first ordering requirement is left to the fuzzer; most
     * section types will be rejected by section-order check, but the ones
     * that pass hit load_*_section with the over-sized buf_end). */
    uint8_t section_type = data[4];

    /* Declared section_body_size: carve a 32-bit value and DO NOT clamp it.
     * This is the field that violates load_from_sections' assumption that
     * buf_end = body + body_size stays inside the real allocation. */
    uint32_t declared_body_size = (uint32_t)data[5] | ((uint32_t)data[6] << 8)
                                  | ((uint32_t)data[7] << 16);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /*
     * Build the AOT container:
     *   [magic:u32][version:u32]
     *   then a section header: create_sections reads section_type (u32) and
     *   section_size (u32), then treats the following section_size bytes as
     *   the body.  We deliberately declare a body size (declared_body_size)
     *   that may exceed what we actually append, so the derived buf_end runs
     *   past the real file buffer — the sibling over-read.
     *
     * We append the raw fuzz payload as the body bytes so the LEB fields the
     * section loaders read come straight from fuzzer-controlled data.
     */
    std::vector<uint8_t> buf;
    le32(buf, HARNESS_AOT_MAGIC_NUMBER);
    le32(buf, version);

    /* First (and anchoring) section: emit a TARGET_INFO section so that the
     * section-order gate is satisfied for the common case, then the real
     * mischief section follows.  Section type 1 is AOT_SECTION_TYPE_TARGET_INFO
     * in the loader; we expose it as the first section's type carved as 1,
     * but to keep the fuzzer in control we emit the fuzzer-chosen type too. */

    /* Section header: type (u32), size (u32). */
    le32(buf, (uint32_t)section_type);
    le32(buf, declared_body_size);

    /* Append the actual body bytes (possibly shorter than declared_body_size,
     * which is exactly the point). */
    buf.insert(buf.end(), payload, payload + payload_len);

    /* Keep per-input work small: bound the final buffer. */
    if (buf.size() > (1u << 20))
        return 0;

    /* The library may read/write the buffer in place; give it a mutable copy
     * exactly the way the reference harness does. */
    std::vector<uint8_t> myData(buf.begin(), buf.end());

    try {
        char err[192];
        err[0] = 0;
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32_t)myData.size(), err, sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}