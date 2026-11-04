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

/*
 * H5 route: initialise the runtime via wasm_runtime_full_init (explicit
 * system-allocator init, a different init path than wasm_runtime_init),
 * then drive the raw fuzz bytes (same mapping as the reference harness:
 * exact-size heap copy, no re-encoding) through the loader. Each load gets
 * its own exact-size heap buffer so any read one byte past a LEB field that
 * ends at the buffer end is caught by ASan.
 *
 * Oracle: the loader is a pure function of its input bytes. Loading two
 * fresh, identical copies of the input must agree on success/failure and
 * on the error message.
 */

static bool g_inited = false;

static bool
init_runtime_once()
{
    if (g_inited)
        return true;
    RuntimeInitArgs init_args;
    memset(&init_args, 0, sizeof(init_args));
    init_args.mem_alloc_type = Alloc_With_System_Allocator;
    if (!wasm_runtime_full_init(&init_args))
        return false;
    g_inited = true;
    return true;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (Size < 4 || Size > 0x100000)
        return 0;
    if (!init_runtime_once())
        return 0;

    char err1[128] = { 0 };
    char err2[128] = { 0 };

    /* First load: same bytes-to-API mapping as the reference harness. */
    std::vector<uint8_t> copy1(Data, Data + Size);
    wasm_module_t m1 = wasm_runtime_load((uint8_t *)copy1.data(),
                                         (uint32_t)Size, err1, sizeof(err1));

    /* Second load: fresh identical copy, via the load_ex option path with
     * a freeable binary. */
    std::vector<uint8_t> copy2(Data, Data + Size);
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = false;
    wasm_module_t m2 = wasm_runtime_load_ex((uint8_t *)copy2.data(),
                                           (uint32_t)Size, &args, err2,
                                           sizeof(err2));

    bool ok1 = m1 != nullptr;
    bool ok2 = m2 != nullptr;

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:load-determinism] identical bytes gave different "
                "load results: first=%d (%s) second=%d (%s)\n",
                ok1, err1, ok2, err2);
        std::abort();
    }
    if (!ok1 && !ok2 && strncmp(err1, err2, sizeof(err1)) != 0) {
        fprintf(stderr,
                "[oracle:load-error-determinism] identical bytes gave "
                "different errors: '%s' vs '%s'\n",
                err1, err2);
        std::abort();
    }

    if (m2)
        wasm_runtime_unload(m2);
    if (m1)
        wasm_runtime_unload(m1);

    return 0;
}