// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// H5 harness: drive an AOT container whose INIT_DATA section declares more
// entries/bytes than are actually present, so load_init_data_section ->
// load_mem_init_data_list / load_table_init_data_list read LEB-prefixed
// counts/lengths against a size-derived buf_end that outruns the real
// allocation.
//
// Route-in NOT used by any accepted harness: we build an AOT module in-memory
// and feed it to wasm_runtime_load_ex() via a LoadArgs with
// wasm_binary_freeable = true. The accepted set only ever calls
// wasm_runtime_load() (freeable == false) or aot_load_from_aot_file directly;
// here we exercise wasm_runtime_load_ex with freeable args, which changes the
// is_load_from_file_buf flag flowing into load_init_data_section.

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include <cstdint>
#include <cstddef>

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

/* AOT constants (from aot_loader.c / aot headers). */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif
#ifndef AOT_CURRENT_VERSION
#define AOT_CURRENT_VERSION 4
#endif

/* AOT section types */
#define AOTSEC_TARGET_INFO 0
#define AOTSEC_INIT_DATA 1

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

static void
put_u16(std::vector<uint8_t> &v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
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

    if (size < 8)
        return 0;

    /*
     * Carve controlling fields from the fuzz bytes. These are the values that
     * the INIT_DATA parser trusts: mem/table init-data counts and the byte
     * counts/offsets inside each entry. We give libFuzzer the FULL range of
     * these so it can push the declared counts/lengths beyond the real buffer.
     */
    size_t pos = 0;
    uint16_t target_info_blob = (uint16_t)data[pos++];

    /* Grab a 32-bit declared count straight from the fuzzer. */
    uint32_t declared_count = 0;
    for (int i = 0; i < 4 && pos < size; i++)
        declared_count |= ((uint32_t)data[pos++]) << (8 * i);

    /* Remainder is payload that the INIT_DATA body consumes. */
    const uint8_t *payload = data + pos;
    size_t payload_len = size - pos;

    /*
     * Build the AOT container in-memory.
     *
     * Layout per create_sections(): each section is
     *   u32 section_type
     *   u32 section_size
     *   <section_body of section_size bytes>
     *
     * The crux of H5: we set section_size to span the whole remaining buffer,
     * but the LEB/count fields inside the INIT_DATA body are driven directly by
     * the fuzzer. When the declared counts/lengths exceed what the body truly
     * contains relative to the real allocation, the LEB reader walks off.
     */
    std::vector<uint8_t> aot;

    /* Header: magic + version. */
    put_u32(aot, (uint32_t)AOT_MAGIC_NUMBER);
    put_u32(aot, (uint32_t)AOT_CURRENT_VERSION);

    /* --- TARGET_INFO section (minimal, must come first). --- */
    {
        std::vector<uint8_t> body;
        /* load_target_info_section reads a bin_type/abi_type/e_type/e_machine
         * header via read_uint16/read_uint32 and then a target string. Keep
         * this small and well-formed enough to pass or to be skipped; we feed
         * zeros so the loader either accepts a generic target or rejects, but
         * either way INIT_DATA ordering is satisfied if accepted.
         *
         * We emit a plausible target_info layout:
         *   u16 bin_type, u16 abi_type, u16 e_type, u16 e_machine,
         *   u32 e_version, u32 e_flags, u32 reserved,
         *   char arch[16]
         */
        put_u16(body, target_info_blob); /* bin_type - fuzz a byte in */
        put_u16(body, 0);                /* abi_type */
        put_u16(body, 0);                /* e_type */
        put_u16(body, 0);                /* e_machine */
        put_u32(body, 0);                /* e_version */
        put_u32(body, 0);                /* e_flags */
        put_u32(body, 0);                /* reserved */
        for (int i = 0; i < 16; i++)
            body.push_back(0); /* arch string */

        put_u32(aot, (uint32_t)AOTSEC_TARGET_INFO);
        put_u32(aot, (uint32_t)body.size());
        aot.insert(aot.end(), body.begin(), body.end());
    }

    /* --- INIT_DATA section (the H5 target). --- */
    {
        std::vector<uint8_t> body;
        /*
         * load_init_data_section begins by reading several scalar fields
         * (memory count/flags, then the mem_init_data_list count and entries,
         * then table init data). We hand it a fuzzer-chosen count up front and
         * then splice the raw payload, so the declared count drives reads
         * beyond the body. We purposely do NOT clamp declared_count.
         */
        put_u32(body, declared_count); /* a count the parser will trust */
        /* splice the raw fuzz payload as the entry data */
        body.insert(body.end(), payload, payload + payload_len);

        /*
         * Critically: declare the section_size as the full body size. The
         * parser derives buf_end from this size; if the declared internal
         * counts imply more bytes than the body actually spans within the real
         * allocation, read_leb over-reads. Give libFuzzer the chance to also
         * UNDER-declare the size (so buf_end lands mid-field) by optionally
         * trimming based on a payload byte.
         */
        uint32_t declared_size = (uint32_t)body.size();
        if (payload_len > 0 && (payload[0] & 0x1)) {
            /* let the fuzzer sometimes lie about size being larger */
            declared_size = (uint32_t)(body.size() + (payload[0] << 4));
        }

        put_u32(aot, (uint32_t)AOTSEC_INIT_DATA);
        put_u32(aot, declared_size);
        aot.insert(aot.end(), body.begin(), body.end());
    }

    /*
     * Route the container through wasm_runtime_load_ex with freeable args
     * (a path the accepted set does not exercise), then also attempt the plain
     * wasm_runtime_load path so mutations that shape a WASM bytecode input
     * (the recorded PoC's dialect) still anchor on the known site.
     */
    char err[128];

    /* New route: load_ex with wasm_binary_freeable = true. */
    try {
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

        WASMModuleCommon *m = wasm_runtime_load_ex(
            aot.data(), (uint32_t)aot.size(), &args, err, sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }
    catch (...) {
        return 0;
    }

    /*
     * Anchor path: pass the ORIGINAL (data, size) through the standard loader
     * the same way the reference harness does, so the recorded WASM-bytecode
     * PoC remains a valid seed and reaches wasm_loader_prepare_bytecode.
     */
    try {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *m =
            wasm_runtime_load(raw.data(), (uint32_t)raw.size(), err, sizeof(err));
        if (m) {
            wasm_runtime_unload(m);
        }
    }
    catch (...) {
        return 0;
    }

    return 0;
}