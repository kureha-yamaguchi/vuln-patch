// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// H4 harness: drive the AOT loader path (load_from_sections via
// aot_load_from_aot_file) by constructing an AOT-dialect container in the
// harness. This opens a NEW ROUTE into the shared root-cause region: the AOT
// section parsers (aot_loader.c:load_from_sections / load_*) read LEB-encoded
// counts bounded by section_body_size with the same trust-the-count
// assumption that caused the interpreter overread. We emit the AOT magic +
// current version words (so wasm_runtime_load takes the Wasm_Module_AoT
// branch) and splice fuzz bytes into the section framing, letting the fuzzer
// vary section_type / section_body_size / body contents freely.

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

/* AOT magic number and current version are taken from the recorded module
 * container form the loader checks in load()/aot_load_from_aot_file. We derive
 * them here as the well-known constants used by this project's AOT format.
 * get_package_type() distinguishes AOT from Wasm by the first 4 bytes. */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

static void
put_u32le(std::vector<uint8_t> &v, uint32_t x)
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

    /* Build the AOT container in the harness so the fuzzer starts inside the
     * right dialect. Layout:
     *   [AOT_MAGIC_NUMBER u32][AOT_CURRENT_VERSION u32]
     *   then a stream of sections, each: [section_type u32][size u32][body...]
     *
     * create_sections() in aot_loader.c walks exactly this framing, so we
     * expose section_type, size, and body contents to fuzzer control. We carve
     * the controlling fields (section type, declared body size vs. actual body
     * length) from the fuzz bytes WITHOUT clamping, so a declared count/size
     * that exceeds the real body reaches the LEB-count parsers unhardened.
     */

    std::vector<uint8_t> buf;
    buf.reserve(size + 32);

    put_u32le(buf, (uint32_t)AOT_MAGIC_NUMBER);
    put_u32le(buf, (uint32_t)AOT_CURRENT_VERSION);

    if (size == 0) {
        /* Still exercise the AOT entry with a bodyless container. */
        WASMModuleCommon *m =
            wasm_runtime_load((uint8 *)buf.data(), (uint32)buf.size(), nullptr, 0);
        if (m)
            wasm_runtime_unload(m);
        return 0;
    }

    /* First byte selects the leading section type. The AOT loader requires the
     * first section to be TARGET_INFO (type 0) for a non-trivial walk, but we
     * give the fuzzer the full range so it can also exercise the "invalid
     * section order" rejection path and other section dispatch arms. */
    size_t pos = 0;
    uint8_t first_type = data[pos++];

    /* Emit a sequence of sections built from the remaining fuzz bytes. Each
     * iteration carves a type and a DECLARED size from the stream, then uses
     * whatever body bytes remain (possibly fewer than declared). This lets the
     * fuzzer create a section whose declared element count / body size exceeds
     * the real body -> the shared root-cause condition in the AOT parsers. */

    /* Section 0: use first_type as the section type, declared size from next
     * bytes, body from a slice of the input. */
    {
        uint32_t decl_size = 0;
        if (pos + 4 <= size) {
            decl_size = (uint32_t)data[pos] | ((uint32_t)data[pos + 1] << 8)
                        | ((uint32_t)data[pos + 2] << 16)
                        | ((uint32_t)data[pos + 3] << 24);
            pos += 4;
        }
        else {
            decl_size = (uint32_t)(size - pos);
        }

        /* Actual body: take the rest of the input (or part of it). */
        size_t body_avail = size - pos;
        size_t body_take = body_avail; /* real bytes we actually append */

        put_u32le(buf, (uint32_t)first_type);
        put_u32le(buf, decl_size); /* declared size, intentionally unclamped */
        for (size_t i = 0; i < body_take; i++)
            buf.push_back(data[pos + i]);
        pos += body_take;
    }

    /* Hand the assembled AOT container to the real public API. This routes
     * through wasm_runtime_load -> wasm_runtime_load_ex -> (AoT branch) ->
     * aot_load_from_aot_file -> load -> create_sections -> load_from_sections
     * -> load_* section parsers, where LEB counts are read against
     * section_body_size. */
    WASMModuleCommon *module =
        wasm_runtime_load((uint8 *)buf.data(), (uint32)buf.size(), nullptr, 0);
    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}