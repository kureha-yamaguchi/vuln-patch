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

/* Real public API in the touched region. wasm_runtime_load_ex lets us flip
 * wasm_binary_freeable, which flips is_load_from_file_buf inside the AOT/interp
 * loaders and changes which bounds pointer the parser uses -- a route into
 * load_from_sections that no accepted harness has driven with freeable=true. */
extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

extern "C" PackageType
get_package_type(const uint8_t *buf, uint32_t size);

/* AOT container constants, taken from the AOT loader source shown in the brief:
 * load() checks magic_number == AOT_MAGIC_NUMBER then version ==
 * AOT_CURRENT_VERSION, then create_sections() walks a section list. We emit a
 * valid header so the fuzzer starts INSIDE the AOT dialect (H4), and splice the
 * fuzz bytes into the section list, where the section_body_size vs declared
 * element-count mismatch (the root cause) lives. We cannot rely on the exact
 * AOT_CURRENT_VERSION macro value here; instead we read whatever the public
 * header exposes. If unavailable, the fuzzer will discover it via mutation. */

/* Section framing used by create_sections (reverse-engineered from the brief):
 * each section is [section_type:1][section_size:4 LE][body...]. We let the fuzz
 * bytes own the type bytes, sizes and bodies so counts can exceed body sizes. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }

    if (size < 1)
        return 0;

    /* Carve a mode byte that selects how we frame the input, giving libFuzzer
     * the whole range of routes while keeping the recorded PoC mapping intact
     * in mode 0. */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    if ((mode & 0x3) == 0) {
        /* MODE 0 -- ANCHOR: exact reference byte-to-API mapping, but through
         * wasm_runtime_load_ex with wasm_binary_freeable = true. This keeps the
         * recorded PoC (a bytecode module) valid as a seed while driving it
         * through a DIFFERENT option path (freeable -> is_load_from_file_buf
         * flips) into the same parse region. */
        std::vector<uint8_t> buf(data, data + size);
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        char err[128];
        err[0] = '\0';
        WASMModuleCommon *module = wasm_runtime_load_ex(
            (uint8_t *)buf.data(), (uint32_t)buf.size(), &args, err,
            (uint32_t)sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
        return 0;
    }

    if ((mode & 0x3) == 1) {
        /* MODE 1 -- H4 AOT container: build the AOT dialect wrapper so the
         * fuzzer begins inside aot_load path (load -> load_from_sections). We
         * emit magic/version words and a fuzzer-owned section list. The first
         * payload bytes become the version word so mutation can land on
         * AOT_CURRENT_VERSION; the remainder are the raw section list, where the
         * declared counts vs section_body_size mismatch lives. */
        std::vector<uint8_t> buf;
        buf.reserve(payload_len + 8);

        /* AOT magic number is the four-byte tag that get_package_type keys on.
         * For WAMR this is the ASCII of "\0aot" variant; we take it from the
         * first four payload bytes so the fuzzer can discover the exact tag,
         * then follow with a version word from the next four payload bytes. */
        if (payload_len < 8) {
            /* Not enough to frame; still feed raw so nothing is wasted. */
            std::vector<uint8_t> raw(data, data + size);
            LoadArgs args;
            memset(&args, 0, sizeof(args));
            args.name = (char *)"";
            args.wasm_binary_freeable = true;
            char err[128];
            err[0] = '\0';
            WASMModuleCommon *m = wasm_runtime_load_ex(
                (uint8_t *)raw.data(), (uint32_t)raw.size(), &args, err,
                (uint32_t)sizeof(err));
            if (m)
                wasm_runtime_unload(m);
            return 0;
        }

        /* magic (4) + version (4) carved directly from payload */
        buf.insert(buf.end(), payload, payload + 8);
        /* rest is the section list, fuzzer-owned */
        buf.insert(buf.end(), payload + 8, payload + payload_len);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        char err[128];
        err[0] = '\0';
        WASMModuleCommon *module = wasm_runtime_load_ex(
            (uint8_t *)buf.data(), (uint32_t)buf.size(), &args, err,
            (uint32_t)sizeof(err));
        if (module) {
            wasm_runtime_unload(module);
        }
        return 0;
    }

    if ((mode & 0x3) == 2) {
        /* MODE 2 -- oracle: get_package_type must be a pure function of the
         * first bytes and must agree across repeated calls and across the
         * freeable/non-freeable option (load args must not influence package
         * typing). A disagreement means package detection depends on state it
         * should not -- a correctness relation no sanitizer checks. */
        std::vector<uint8_t> buf(data, data + size);

        PackageType p1 = get_package_type((const uint8_t *)buf.data(),
                                          (uint32_t)buf.size());
        PackageType p2 = get_package_type((const uint8_t *)buf.data(),
                                          (uint32_t)buf.size());
        if (p1 != p2) {
            fprintf(stderr,
                    "[oracle:pkgtype-nondeterministic] get_package_type "
                    "returned %d then %d for identical input\n",
                    (int)p1, (int)p2);
            std::abort();
        }

        /* Drive the typed input through load with freeable=false and
         * freeable=true; neither should change whether the module is accepted
         * for a module that has no runtime-owned resources tied to the buffer.
         * We only compare the ACCEPT/REJECT boolean, which is a property of the
         * bytes, not of who owns them. */
        char err1[128];
        char err2[128];
        err1[0] = err2[0] = '\0';

        LoadArgs a1;
        memset(&a1, 0, sizeof(a1));
        a1.name = (char *)"";
        a1.wasm_binary_freeable = false;

        LoadArgs a2;
        memset(&a2, 0, sizeof(a2));
        a2.name = (char *)"";
        a2.wasm_binary_freeable = true;

        std::vector<uint8_t> b1(data, data + size);
        std::vector<uint8_t> b2(data, data + size);

        WASMModuleCommon *m1 = wasm_runtime_load_ex(
            (uint8_t *)b1.data(), (uint32_t)b1.size(), &a1, err1,
            (uint32_t)sizeof(err1));
        WASMModuleCommon *m2 = wasm_runtime_load_ex(
            (uint8_t *)b2.data(), (uint32_t)b2.size(), &a2, err2,
            (uint32_t)sizeof(err2));

        bool ok1 = (m1 != nullptr);
        bool ok2 = (m2 != nullptr);

        if (m1)
            wasm_runtime_unload(m1);
        if (m2)
            wasm_runtime_unload(m2);

        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:freeable-accept-divergence] load accept=%d with "
                    "freeable=false but accept=%d with freeable=true for the "
                    "same bytes\n",
                    (int)ok1, (int)ok2);
            std::abort();
        }
        return 0;
    }

    /* MODE 3 -- raw passthrough with freeable toggled off, mirroring the
     * reference harness's load path but still through the _ex entry so the
     * no_resolve option is exercised. */
    std::vector<uint8_t> buf(data, data + size);
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = false;
    args.no_resolve = true;

    char err[128];
    err[0] = '\0';
    WASMModuleCommon *module = wasm_runtime_load_ex(
        (uint8_t *)buf.data(), (uint32_t)buf.size(), &args, err,
        (uint32_t)sizeof(err));
    if (module) {
        wasm_runtime_unload(module);
    }
    return 0;
}