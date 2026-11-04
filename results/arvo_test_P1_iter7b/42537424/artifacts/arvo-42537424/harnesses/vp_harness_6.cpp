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

#include "ggml.h"

jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

// --- small GGUF emitter helpers -------------------------------------------
namespace {

enum {
    GGUF_T_UINT8   = 0,
    GGUF_T_UINT32  = 4,
    GGUF_T_UINT64  = 10,
};

void put_bytes(std::vector<uint8_t> &b, const void *p, size_t n) {
    const uint8_t *q = (const uint8_t *)p;
    b.insert(b.end(), q, q + n);
}
void put_u32(std::vector<uint8_t> &b, uint32_t v) { put_bytes(b, &v, 4); }
void put_u64(std::vector<uint8_t> &b, uint64_t v) { put_bytes(b, &v, 8); }
void put_str(std::vector<uint8_t> &b, const char *s) {
    uint64_t n = (uint64_t)strlen(s);
    put_u64(b, n);
    put_bytes(b, s, (size_t)n);
}
void put_str_n(std::vector<uint8_t> &b, const char *s, uint64_t n) {
    put_u64(b, n);
    put_bytes(b, s, (size_t)n);
}

// carve a little-endian integer from data at off, 0 if out of range
uint64_t carve_u64(const uint8_t *data, size_t size, size_t off) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; i++) {
        if (off + i < size) v |= (uint64_t)data[off + i] << (8 * i);
    }
    return v;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) { llama_backend_init(); inited = true; }

    if (size < 24) return 0;

    // ---- controlling fields carved from fuzz bytes (full range, unclamped) ----
    const uint32_t alignment   = (uint32_t)carve_u64(data, size, 0);  // general.alignment
    const uint64_t tensor_off  = carve_u64(data, size, 4);            // tensor info offset (near SIZE_MAX possible)
    const uint32_t tensor_type = (uint32_t)(carve_u64(data, size, 12) % 2); // F32/F16 (valid types)
    const uint64_t ne0_raw     = carve_u64(data, size, 16);
    // keep ne within something gguf_init validation accepts, but still fuzzer-driven
    const uint64_t ne0         = (ne0_raw % 4096) + 1;

    // remainder of fuzz bytes becomes trailing payload (tensor data region)
    const uint8_t *payload     = data + 24;
    const size_t   payload_len = size - 24;

    // ---- build a GGUF v3 container -------------------------------------------
    std::vector<uint8_t> g;
    put_bytes(g, "GGUF", 4);
    put_u32(g, 3);              // version

    const uint64_t n_tensors = 1;
    const uint64_t n_kv      = 2;
    put_u64(g, n_tensors);
    put_u64(g, n_kv);

    // KV: general.architecture = "llama" (so loader proceeds a bit)
    put_str(g, "general.architecture");
    put_u32(g, GGUF_T_UINT8 == 0 ? 8 /*string type id*/ : 8);
    // Correct string gguf type id is 8; emit it explicitly.
    // (The line above wrote a u32; fix: we must write the type then the value.)
    // -- redo cleanly below instead; discard and rebuild to avoid id confusion.
    g.clear();
    put_bytes(g, "GGUF", 4);
    put_u32(g, 3);
    put_u64(g, n_tensors);
    put_u64(g, n_kv);

    // KV #1: general.architecture (string, type id 8)
    put_str(g, "general.architecture");
    put_u32(g, 8);               // GGUF_TYPE_STRING
    put_str(g, "llama");

    // KV #2: general.alignment (uint32, type id 4) -- FUZZER OWNED, unclamped
    put_str(g, "general.alignment");
    put_u32(g, GGUF_T_UINT32);   // 4
    put_u32(g, alignment);

    // Tensor info #0
    put_str(g, "weight.0");      // short name, valid
    put_u32(g, 1);               // n_dims
    put_u64(g, ne0);             // ne[0]
    put_u32(g, tensor_type);     // type (0=F32,1=F16)
    put_u64(g, tensor_off);      // offset -- FUZZER OWNED, may be near SIZE_MAX

    // Append tensor data payload so the file has some body.
    // Pad to a plausible alignment boundary (best effort; fuzzer may break it).
    put_bytes(g, payload, payload_len);
    // extra slack so bounds checks have room on non-overflow inputs
    for (int i = 0; i < 64; i++) g.push_back(0);

    // ---- NEW ROUTE: parse the same container directly via public gguf API ----
    // Write to temp file (gguf_init_from_file wants a path).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(g.data(), g.size(), 1, fp);
    fclose(fp);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        struct ggml_context *mctx = NULL;
        struct gguf_init_params gp = { /*no_alloc=*/true, /*ctx=*/&mctx };
        struct gguf_context *gctx = gguf_init_from_file(filename, gp);

        if (gctx) {
            const int nt = (int)gguf_get_version(gctx) >= 0 ? 1 : 1; // keep gctx live
            (void)nt;

            // ORACLE: replicate the trusted arithmetic in llama_tensor_weight
            // and check the invariant the vulnerable code relies upon.
            const size_t data_off = gguf_get_data_offset(gctx);

            // Walk the ggml tensors and, for each, see if its name round-trips.
            if (mctx) {
                for (struct ggml_tensor *cur = ggml_get_first_tensor(mctx);
                     cur; cur = ggml_get_next_tensor(mctx, cur)) {
                    const char *nm = ggml_get_name(cur);
                    int ti = gguf_find_tensor(gctx, nm);

                    // Invariant H2/H5: a tensor built from this gguf context must
                    // round-trip to a valid index. If it does not, the consumer
                    // (llama_tensor_weight) would index infos[-1] -> OOB read.
                    if (ti < 0) {
                        fprintf(stderr,
                            "[oracle:roundtrip] ggml tensor '%s' has no gguf index "
                            "(find_tensor=%d) -> would read infos[%d]\n",
                            nm ? nm : "(null)", ti, ti);
                        std::abort();
                    }

                    // Only query offset for a validated index.
                    const size_t toff  = gguf_get_tensor_offset(gctx, ti);
                    const size_t nbytes = ggml_nbytes(cur);
                    const size_t offs   = data_off + toff;

                    // H5 invariant: data_off + tensor_off must not silently wrap.
                    // The vulnerable bounds check (offs+nbytes < offs) only detects
                    // the nbytes overflow, NOT the data_off+toff overflow.
                    if (toff != 0 && offs < data_off) {
                        fprintf(stderr,
                            "[oracle:dataoff-overflow] data_off=%zu + toff=%zu "
                            "wrapped to offs=%zu (align=%u)\n",
                            data_off, toff, offs, alignment);
                        std::abort();
                    }
                }
            }

            gguf_free(gctx);
            if (mctx) ggml_free(mctx);
        }
    }

    // ---- ANCHOR: drive the SAME container through the public model loader ----
    // This reaches llama_model_loader -> llama_tensor_weight -> gguf_get_data_offset
    // + gguf_get_tensor_offset, the assigned H5 construction frame.
    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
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