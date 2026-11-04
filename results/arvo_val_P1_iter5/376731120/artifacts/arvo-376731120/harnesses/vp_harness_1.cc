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

/*
 * H2: reach wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read along the
 * Code-section bytecode path, exercising read_leb call sites OTHER than the
 * one in the recorded PoC.
 *
 * Root cause: bh_leb_read's bound check '(uintptr_t)buf + offset + 1 >
 * (uintptr_t)buf_end' permits reading buf[offset] when buf+offset == buf_end,
 * i.e. a 1-byte over-read when a LEB field runs right up to code_size and the
 * last byte still has the 0x80 continuation bit set.
 *
 * Strategy: build a valid-enough wasm container (magic/version + Type +
 * Function + Memory + Code sections) in the harness so the loader reaches the
 * bytecode-prepare stage. The function body is placed so that its last bytes
 * are fuzzer-controlled opcode + LEB immediate bytes, and the body ends exactly
 * at code_size. If the fuzzer makes the last immediate byte carry the 0x80
 * continuation bit at exactly code end, read_leb reads one past the buffer.
 *
 * The opcode and immediate bytes are carved from the fuzz input so libFuzzer
 * can steer toward memory.load (0x28..), i64.const (0x42), global.get (0x23),
 * local.get (0x20), etc. -- a different read_leb call site than the PoC's.
 *
 * We do NOT hard-code the PoC; the fuzzer's own mutations of the seed drive the
 * trailing opcode/immediate region. The recorded PoC still flows through
 * wasm_runtime_load(data,size) unchanged, so it remains a valid seed.
 */

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* append unsigned LEB128 */
static void
put_uleb(std::vector<uint8_t> &v, uint32_t x)
{
    do {
        uint8_t b = x & 0x7f;
        x >>= 7;
        if (x)
            b |= 0x80;
        v.push_back(b);
    } while (x);
}

static WASMModuleCommon *
try_load(const uint8_t *buf, size_t sz)
{
    if (sz == 0 || sz > 0x40000000u)
        return nullptr;
    std::vector<uint8_t> copy(buf, buf + sz);
    char err[128];
    err[0] = 0;
    WASMModuleCommon *m = wasm_runtime_load((uint8_t *)copy.data(),
                                            (uint32)copy.size(), err,
                                            sizeof(err));
    return m;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }

    /* ---- Anchor: drive the raw fuzz bytes straight at the public API, the
     * exact mapping the reference harness (and the recorded PoC) uses. ---- */
    {
        WASMModuleCommon *m = try_load(data, size);
        if (m)
            wasm_runtime_unload(m);
    }

    /* ---- Explore: synthesize a wasm container whose Code-section function
     * body ends with a fuzzer-chosen opcode + LEB immediate that runs right up
     * to code_size, exercising a read_leb call site other than the PoC's. ---- */
    if (size >= 2) {
        /* carve the trailing opcode + immediate bytes from the fuzz input */
        uint8_t opcode = data[0];
        /* immediate payload: up to a handful of bytes, fuzzer-owned, sized from
         * byte[1] so the fuzzer controls whether the last LEB byte sets 0x80 */
        size_t imm_len = (data[1] % 6) + 1; /* 1..6 bytes */
        const uint8_t *imm_src = data + 2;
        size_t imm_avail = (size > 2) ? (size - 2) : 0;
        if (imm_len > imm_avail)
            imm_len = imm_avail;

        std::vector<uint8_t> body; /* the function code body (exprs) */
        /* The opcode and its immediate(s) placed so the body ends exactly at
         * the final immediate byte. Many opcodes take LEB immediates:
         *   0x20 local.get <uleb idx>
         *   0x21 local.set <uleb idx>
         *   0x23 global.get <uleb idx>
         *   0x24 global.set <uleb idx>
         *   0x28 i32.load  <uleb align> <uleb offset>
         *   0x41 i32.const <sleb>
         *   0x42 i64.const <sleb>
         *   0x10 call      <uleb idx>
         * We emit the opcode then dump the fuzzer immediate bytes verbatim; if
         * the last byte has 0x80 set and lands exactly at code end, read_leb
         * over-reads by one. */
        body.push_back(opcode);
        for (size_t i = 0; i < imm_len; i++)
            body.push_back(imm_src[i]);
        /* NOTE: deliberately no trailing 0x0b (end) -> body ends right at the
         * last immediate byte, maximizing the chance code ends mid-LEB. */

        uint32_t code_size = (uint32_t)body.size();

        std::vector<uint8_t> mod;
        /* magic + version */
        mod.push_back(0x00);
        mod.push_back(0x61);
        mod.push_back(0x73);
        mod.push_back(0x6d);
        put_u32(mod, 0x00000001);

        /* Type section (id 1): one type () -> () */
        {
            std::vector<uint8_t> sec;
            put_uleb(sec, 1);     /* count */
            sec.push_back(0x60);  /* func */
            put_uleb(sec, 0);     /* param count */
            put_uleb(sec, 0);     /* result count */
            mod.push_back(0x01);
            put_uleb(mod, (uint32_t)sec.size());
            mod.insert(mod.end(), sec.begin(), sec.end());
        }

        /* Function section (id 3): one function using type 0 */
        {
            std::vector<uint8_t> sec;
            put_uleb(sec, 1); /* count */
            put_uleb(sec, 0); /* type index */
            mod.push_back(0x03);
            put_uleb(mod, (uint32_t)sec.size());
            mod.insert(mod.end(), sec.begin(), sec.end());
        }

        /* Memory section (id 5): one memory, min 1 (so mem-access opcodes are
         * valid enough to reach their LEB reads) */
        {
            std::vector<uint8_t> sec;
            put_uleb(sec, 1);    /* count */
            sec.push_back(0x00); /* flags: no max */
            put_uleb(sec, 1);    /* min pages */
            mod.push_back(0x05);
            put_uleb(mod, (uint32_t)sec.size());
            mod.insert(mod.end(), sec.begin(), sec.end());
        }

        /* Code section (id 10): one body. Body layout:
         *   <code_size uleb> <local_decl_count uleb=0> <body bytes...>
         * We make the per-function "code size" field cover exactly
         * local_decl_count(1 byte) + body, so func->code_size ends precisely at
         * the last immediate byte. */
        {
            std::vector<uint8_t> fnbody;
            put_uleb(fnbody, 0); /* local decl count = 0 */
            fnbody.insert(fnbody.end(), body.begin(), body.end());

            std::vector<uint8_t> sec;
            put_uleb(sec, 1); /* func count */
            put_uleb(sec, (uint32_t)fnbody.size()); /* code size */
            sec.insert(sec.end(), fnbody.begin(), fnbody.end());

            mod.push_back(0x0a);
            put_uleb(mod, (uint32_t)sec.size());
            mod.insert(mod.end(), sec.begin(), sec.end());
        }

        (void)code_size;

        WASMModuleCommon *m = try_load(mod.data(), mod.size());
        if (m)
            wasm_runtime_unload(m);
    }

    /* Note: we intentionally do NOT call wasm_runtime_destroy() per input;
     * the runtime is initialised once (static) to keep executions fast. */
    return 0;
}