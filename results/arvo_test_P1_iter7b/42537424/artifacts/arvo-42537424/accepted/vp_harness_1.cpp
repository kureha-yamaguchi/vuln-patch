/* Copyright 2024 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
      http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

// ---------------------------------------------------------------------------
// H2: drive gguf_get_tensor_offset(ctx, -1) via the real public API
// (llama_load_model_from_file -> llama_model_loader -> llama_tensor_weight).
//
// Root cause: gguf_init_from_file copies a >=64-byte tensor-info name into the
// 64-byte ggml_tensor::name with truncation. gguf_find_tensor then fails to
// match the truncated name and returns -1, which llama_tensor_weight forwards
// unchecked into gguf_get_tensor_offset(ctx, -1) -> ctx->infos[-1].offset.
//
// Strategy: synthesise a minimally-valid GGUFv3 container entirely inside the
// harness so the fuzzer starts inside the right dialect, and let it mutate the
// controlling fields (tensor name length / bytes, n_dims, ne, type, offset,
// alignment KV). We do NOT clamp the name length — the fuzzer owns the whole
// range so it can drive the >=GGML_MAX_NAME case (and shorter near-collisions).
// ---------------------------------------------------------------------------

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

// GGUF value type tags (match ggml gguf_type enum values)
enum {
    GGUF_T_UINT8   = 0,
    GGUF_T_INT8    = 1,
    GGUF_T_UINT16  = 2,
    GGUF_T_INT16   = 3,
    GGUF_T_UINT32  = 4,
    GGUF_T_INT32   = 5,
    GGUF_T_FLOAT32 = 6,
    GGUF_T_BOOL    = 7,
    GGUF_T_STRING  = 8,
    GGUF_T_ARRAY   = 9,
    GGUF_T_UINT64  = 10,
};

static void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (8 * i)));
}
static void put_u64(std::vector<uint8_t> &b, uint64_t v) {
    for (int i = 0; i < 8; i++) b.push_back((uint8_t)(v >> (8 * i)));
}
static void put_i32(std::vector<uint8_t> &b, int32_t v) { put_u32(b, (uint32_t)v); }
static void put_bytes(std::vector<uint8_t> &b, const uint8_t *p, size_t n) {
    b.insert(b.end(), p, p + n);
}
static void put_gguf_string(std::vector<uint8_t> &b, const uint8_t *p, uint64_t n) {
    put_u64(b, n);
    put_bytes(b, p, (size_t)n);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        llama_backend_init();
        initialized = true;
    }

    // Need a few control bytes up front; the rest is the raw name payload.
    if (size < 8) {
        return 0;
    }

    // Carve controlling fields from the first bytes. Give the fuzzer full range.
    size_t off = 0;
    const uint8_t name_len_ctrl = data[off++]; // raw: allows >=64 (truncation)
    const uint8_t n_dims_ctrl   = data[off++];
    const uint8_t type_ctrl     = data[off++];
    const uint8_t align_ctrl    = data[off++];
    uint64_t tensor_offset = 0;
    for (int i = 0; i < 4 && off < size; i++) {
        tensor_offset |= (uint64_t)data[off++] << (8 * i);
    }

    // Remaining bytes feed the tensor name. The name length is chosen by the
    // fuzzer; we scale it so it can easily hit >= GGML_MAX_NAME (64) which is
    // the exact condition that triggers the -1 index path.
    const uint8_t *payload = data + off;
    size_t payload_avail = size - off;

    // name length: 0..255 from control byte, capped by available payload bytes.
    uint64_t name_len = name_len_ctrl;
    if (name_len > payload_avail) {
        name_len = payload_avail;
    }
    // Build the actual name bytes (may be empty).
    std::vector<uint8_t> name_bytes(payload, payload + name_len);
    // Ensure no embedded NULs truncate interpretation unexpectedly? gguf stores
    // length-prefixed strings, so leave bytes as-is. But avoid '/' confusion;
    // leave it to the fuzzer.

    // Clamp n_dims into GGUF validity range (1..GGML_MAX_DIMS==4); ggml rejects
    // out-of-range dims before constructing the ggml context, which we need to
    // reach the per-tensor loop. Keep it small so validation passes.
    uint32_t n_dims = (n_dims_ctrl % 4) + 1;

    // type: keep in the valid ggml_type range so gguf accepts the info.
    // GGML_TYPE_COUNT is well above 30; use modulo small set of common types.
    static const uint32_t types[] = { 0 /*F32*/, 1 /*F16*/, 8 /*Q8_0*/ };
    uint32_t ttype = types[type_ctrl % (sizeof(types) / sizeof(types[0]))];

    // ---- Build the GGUF container ----
    std::vector<uint8_t> g;
    g.reserve(256 + name_bytes.size());

    // magic "GGUF"
    g.push_back('G'); g.push_back('G'); g.push_back('U'); g.push_back('F');
    // version 3
    put_u32(g, 3);

    const uint64_t n_tensors = 1;
    const uint64_t n_kv      = 1; // general.alignment

    put_u64(g, n_tensors);
    put_u64(g, n_kv);

    // --- KV: general.alignment = u32 ---
    {
        static const char kalign[] = "general.alignment";
        put_gguf_string(g, (const uint8_t *)kalign, sizeof(kalign) - 1);
        put_u32(g, GGUF_T_UINT32);
        // alignment must be a power of two and non-zero for gguf to accept.
        // Let the fuzzer vary it across valid power-of-two choices.
        static const uint32_t aligns[] = { 1, 2, 4, 8, 16, 32, 64, 128, 256 };
        uint32_t align = aligns[align_ctrl % (sizeof(aligns) / sizeof(aligns[0]))];
        put_u32(g, align);
    }

    // --- Tensor info ---
    // name (length-prefixed). name_len may be >= 64 -> truncation in ggml.
    put_gguf_string(g, name_bytes.data(), name_len);
    // n_dims
    put_u32(g, n_dims);
    // ne[n_dims] as u64 each. Keep each dimension tiny (1) so nbytes is small
    // and validation passes; the bug is about the name, not the size.
    for (uint32_t d = 0; d < n_dims; d++) {
        put_u64(g, 1);
    }
    // type
    put_u32(g, ttype);
    // offset (u64) - aligned to 'align' is required by gguf; use 0 which is
    // always valid regardless of alignment.
    put_u64(g, 0);

    // Tensor data region: after the header+info there is padding to alignment
    // then the raw tensor data. With ne all 1 and type F32/F16/Q8_0 the data is
    // at most a few dozen bytes. Append generous padding+data so file-bounds
    // checks (which run AFTER the vulnerable index read) have bytes to look at.
    // The crash under test happens before any valid data is needed, but keep
    // the file self-consistent enough to progress.
    for (int i = 0; i < 512; i++) g.push_back(0);

    // Write to a temp file (llama only takes a path).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h2.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(g.data(), 1, g.size(), fp);
    fclose(fp);

    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.vocab_only = false;
    params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        llama_model *model = llama_load_model_from_file(filename, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    return 0;
}