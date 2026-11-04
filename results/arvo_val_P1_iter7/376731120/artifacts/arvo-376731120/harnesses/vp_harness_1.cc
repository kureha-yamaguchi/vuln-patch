// Copyright (C) 2019 Intel Corporation. All rights reserved.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
// Sibling-bug harness for ARVO WAMR heap-buffer-overflow in bh_leb_read.
// Assigned hypothesis H2: load_function_section (GC / reference-types branch).
//
// Root cause: the loader trusts a per-function body size LEB in the code
// section and derives func->code_size from a pointer bounded by the code
// section end rather than the per-function body end. When a local run is read
// past the declared body (GC build: a ref-typed local that also needs a heap
// type LEB), code_size wraps huge and read_leb/bh_leb_read overread the module.
//
// This harness builds a GC/reference-types container in-memory (fixed
// \0asm v1 header, a func-sig type section, a function section, and a code
// section whose body size is truncated while its local run declares a ref
// value type with a trailing heap-type index). The fuzzer owns the body size,
// the local count/type and the heap-type bytes, so it starts inside the right
// dialect and only has to push the fields that matter.
//
// Anchor: the raw (data,size) wasm bytes are still passed to the same public
// API the reference harness uses (wasm_runtime_load), so the recorded PoC
// remains a valid seed. We alternate between the PoC-shaped raw path and the
// GC-container variant based on a carved selector byte so the fuzzer explores
// both without re-encoding the anchor into noise.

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

static void
ensure_runtime_initialized()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

/* Append a single byte. */
static inline void
emit(std::vector<uint8_t> &v, uint8_t b)
{
    v.push_back(b);
}

/* Append an unsigned LEB128 of a small value (fits callers' needs). */
static void
emit_uleb(std::vector<uint8_t> &v, uint32_t val)
{
    do {
        uint8_t byte = val & 0x7f;
        val >>= 7;
        if (val)
            byte |= 0x80;
        v.push_back(byte);
    } while (val);
}

/*
 * Build a GC/reference-types wasm module whose code section declares a local
 * run using a ref value type that also pulls a trailing heap-type LEB, while
 * the per-function body size is driven by the fuzzer (and typically truncated).
 *
 * Layout:
 *   magic + version
 *   type section (1): one func type () -> ()
 *   function section (3): 1 function, type index 0
 *   code section (10): 1 body
 *     body_size   <- fuzzer-controlled (the truncated field)
 *     local_decl_count <- fuzzer-controlled
 *     run: local_count <- fuzzer-controlled, value_type <- fuzzer (ref type),
 *          heap_type LEB <- fuzzer (only read in the GC ref branch)
 *     trailing opcode bytes (local.get stream) from leftover fuzz bytes
 */
static std::vector<uint8_t>
build_gc_variant(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> m;

    /* \0asm, version 1 */
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    m.insert(m.end(), hdr, hdr + 8);

    /* carve controlling fields from the fuzz bytes */
    size_t idx = 0;
    auto take = [&](uint8_t def) -> uint8_t {
        return (idx < size) ? data[idx++] : def;
    };

    uint8_t body_size = take(0x01);        /* truncated body size (PoC-like) */
    uint8_t local_decl_count = take(0x01); /* number of local runs */
    uint8_t run_count = take(0x20);        /* locals in the run (PoC uses 0x20) */
    uint8_t value_type = take(0x6b);       /* ref value type (GC: 0x6b/0x6c...) */
    uint8_t heap_type0 = take(0x00);       /* heap-type LEB byte(s) */
    uint8_t heap_type1 = take(0x7f);

    /* ---- type section: one func type () -> () ---- */
    {
        std::vector<uint8_t> sec;
        emit_uleb(sec, 1);    /* type count */
        emit(sec, 0x60);      /* func form */
        emit_uleb(sec, 0);    /* param count */
        emit_uleb(sec, 0);    /* result count */
        emit(m, 0x01);        /* section id: type */
        emit_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* ---- function section: one function using type 0 ---- */
    {
        std::vector<uint8_t> sec;
        emit_uleb(sec, 1);    /* function count */
        emit_uleb(sec, 0);    /* type index 0 */
        emit(m, 0x03);        /* section id: function */
        emit_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* ---- code section ---- */
    {
        /* Build the body content we would like to lay down. The declared
           body_size is fuzzer-controlled and intentionally may not match the
           real content length, so the local run (and heap type) can be read
           past the declared body end. */
        std::vector<uint8_t> body;
        emit_uleb(body, local_decl_count); /* number of local runs */
        emit_uleb(body, run_count);        /* locals in first run */
        emit(body, value_type);            /* value type (ref in GC build) */
        /* heap-type immediate: only consumed by the GC ref-type branch. */
        emit(body, heap_type0);
        if (heap_type1 & 0x80)
            emit(body, heap_type1);

        /* trailing opcode stream from leftover fuzz bytes (local.get etc.),
           so wasm_loader_prepare_bytecode has something to read against the
           (possibly wrapped) code_size. */
        std::vector<uint8_t> tail;
        for (; idx < size; ++idx)
            tail.push_back(data[idx]);
        if (tail.empty()) {
            /* default to a local.get with truncated immediate */
            tail.push_back(0x20);
            tail.push_back(0x20);
        }

        std::vector<uint8_t> code_body;
        /* func body size: fuzzer-controlled, NOT clamped to content length */
        emit_uleb(code_body, (uint32_t)body_size);
        code_body.insert(code_body.end(), body.begin(), body.end());
        code_body.insert(code_body.end(), tail.begin(), tail.end());

        std::vector<uint8_t> sec;
        emit_uleb(sec, 1); /* function body count */
        sec.insert(sec.end(), code_body.begin(), code_body.end());

        emit(m, 0x0a); /* section id: code */
        emit_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    return m;
}

static void
try_load(uint8_t *buf, uint32_t len)
{
    char error_buf[128];
    error_buf[0] = '\0';
    WASMModuleCommon *module =
        wasm_runtime_load(buf, len, error_buf, (uint32_t)sizeof(error_buf));
    if (module) {
        wasm_runtime_unload(module);
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_runtime_initialized();

    if (size == 0)
        return 0;

    /* Selector: route the input either through the raw PoC-shaped path
       (anchor) or the GC-container variant (explore). The PoC starts with
       0x00 0x61 ('.' 'a') so a module that already looks like wasm bytecode
       is replayed verbatim, keeping the seed valid. */
    bool looks_like_wasm =
        (size >= 4 && data[0] == 0x00 && data[1] == 0x61 && data[2] == 0x73
         && data[3] == 0x6d);

    if (looks_like_wasm) {
        /* Anchor path: pass bytes unchanged to the same public API the
           reference harness uses. libFuzzer disallows modifying Data, so copy. */
        std::vector<uint8_t> raw(data, data + size);
        try_load(raw.data(), (uint32_t)raw.size());
    }

    /* Explore path: always also drive the GC/reference-types variant so the
       fuzzer's mutations reach the ref-typed-local branch of
       load_function_section even from non-wasm-looking seeds. */
    {
        std::vector<uint8_t> gc = build_gc_variant(data, size);
        if (!gc.empty())
            try_load(gc.data(), (uint32_t)gc.size());
    }

    return 0;
}