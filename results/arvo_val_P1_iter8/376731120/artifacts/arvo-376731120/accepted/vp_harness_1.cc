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

static bool g_inited = false;

/* Load from an exact-size heap copy so ASan sees any read past the end. */
static void
load_exact(const uint8_t *buf, size_t len)
{
    if (len == 0 || len > 0x7fffffff)
        return;
    try {
        std::vector<uint8_t> copy(buf, buf + len);
        char error_buf[128] = { 0 };
        wasm_module_t module = wasm_runtime_load(
            (uint8_t *)copy.data(), (uint32)len, error_buf, sizeof(error_buf));
        if (module) {
            wasm_runtime_unload(module);
        }
    }
    catch (...) {
        return;
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* 1) Anchor: same mapping as the reference harness (raw bytes as a
     *    module, exact-size heap copy). */
    try {
        std::vector<uint8_t> myData(Data, Data + Size);
        wasm_module_t module =
            wasm_runtime_load((uint8_t *)myData.data(), (uint32)Size,
                              nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }
    catch (...) {
        return 0;
    }

    if (Size < 2)
        return 0;

    /* 2) Same input truncated: any section whose declared size reaches
     *    beyond the new end must be rejected before its LEB fields are
     *    read. The cut point is chosen by the last byte. */
    {
        size_t cut = (size_t)Data[Size - 1] % Size;
        if (cut > 0 && cut < Size)
            load_exact(Data, Size - cut);
    }

    /* 3) H2 scaffold: valid "\0asm" v1 header, then a fuzzer-owned
     *    section id, raw fuzzer-owned section-size LEB (up to 5 bytes,
     *    unclamped), then whatever bytes remain. The declared size will
     *    usually exceed the bytes actually present. */
    {
        static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                        0x01, 0x00, 0x00, 0x00 };
        try {
            std::vector<uint8_t> buf;
            buf.reserve(Size + 16);
            buf.insert(buf.end(), hdr, hdr + 8);

            size_t pos = 0;
            uint8_t sec_id = Data[pos++];
            buf.push_back(sec_id);

            /* copy LEB bytes for the section size, raw */
            size_t leb_n = 0;
            while (pos < Size && leb_n < 5) {
                uint8_t b = Data[pos++];
                buf.push_back(b);
                leb_n++;
                if ((b & 0x80) == 0)
                    break;
            }
            /* trailing section body bytes (truncated relative to the
             * declared size in most cases) */
            if (pos < Size)
                buf.insert(buf.end(), Data + pos, Data + Size);

            load_exact(buf.data(), buf.size());

            /* also a variant where the scaffolded section is preceded by
             * a well-formed type section, so later sections pass the
             * ordering checks and reach their count/index LEB reads */
            static const uint8_t type_sec[] = { 0x01, 0x05, 0x01, 0x60,
                                                0x01, 0x7f, 0x00 };
            std::vector<uint8_t> buf2;
            buf2.reserve(buf.size() + sizeof(type_sec));
            buf2.insert(buf2.end(), hdr, hdr + 8);
            buf2.insert(buf2.end(), type_sec, type_sec + sizeof(type_sec));
            buf2.insert(buf2.end(), buf.begin() + 8, buf.end());
            load_exact(buf2.data(), buf2.size());
        }
        catch (...) {
            return 0;
        }
    }

    return 0; /* Values other than 0 and -1 are reserved for future use. */
}