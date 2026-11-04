/* Variant-analysis harness for the gguf_get_tensor_offset heap-buffer-overflow.
   Root cause: llama_tensor_weight() calls gguf_find_tensor() to obtain a tensor
   index, then passes that index straight into gguf_get_tensor_offset() WITHOUT
   checking that the index is valid (>= 0 and < n_tensors). When the index is -1
   (tensor not found) the code reads ctx->infos[-1].offset, an out-of-bounds read.

   This harness keeps the reference harness's exact byte-to-API mapping (the whole
   input is written verbatim to a file and passed to llama_load_model_from_file),
   so the recorded PoC still triggers the known crash. To open a NEW ROUTE, we
   also call several public gguf_* / ggml_* query APIs that no accepted harness
   calls (gguf_init_from_file, gguf_get_n_kv, gguf_get_version,
   gguf_get_data_offset, ggml_get_first_tensor, ggml_get_next_tensor,
   gguf_find_tensor, gguf_get_tensor_offset, ggml_nbytes, gguf_free) directly on
   the parsed context BEFORE invoking the model loader. This exercises the same
   under-fuzzed region through an independent entry path and adds an oracle that
   validates the index-bounds relation the vulnerable code violates. */

#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "ggml.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

// Replicate the loader's inner computation using only public APIs, so we can
// assert the bounds relation that llama_tensor_weight() fails to check.
static void probe_gguf(const char *filename) {
    struct ggml_context *ctx = NULL;
    struct gguf_init_params params = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &ctx,
    };

    struct gguf_context *gguf_ctx = gguf_init_from_file(filename, params);
    if (!gguf_ctx) {
        return;
    }

    // Exercise metadata query APIs (new route into the region).
    const int n_kv = gguf_get_n_kv(gguf_ctx);
    (void) gguf_get_version(gguf_ctx);
    const size_t data_off = gguf_get_data_offset(gguf_ctx);

    for (int i = 0; i < n_kv; i++) {
        (void) gguf_get_kv_type(gguf_ctx, i);
    }

    if (ctx != NULL) {
        for (struct ggml_tensor *cur = ggml_get_first_tensor(ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(ctx, cur)) {

            const char *name = ggml_get_name(cur);

            // This mirrors the exact lookup done inside llama_tensor_weight:
            //   idx = gguf_find_tensor(gguf_ctx, name)
            //   offs = data_off + gguf_get_tensor_offset(gguf_ctx, idx)
            const int idx = gguf_find_tensor(gguf_ctx, name);

            // ORACLE: a correct implementation must never index infos[] with a
            // negative (not-found) index. The vulnerable loader uses the raw
            // result of gguf_find_tensor without this check.
            if (idx < 0) {
                fprintf(stderr,
                        "[oracle:tensor-index] gguf_find_tensor returned %d for "
                        "a tensor enumerated from the same context (name='%s')\n",
                        idx, name ? name : "(null)");
                std::abort();
            }

            // Only touch the offset when the index is provably in-bounds, so we
            // do not manufacture a false positive by replaying the known OOB.
            const size_t t_off = gguf_get_tensor_offset(gguf_ctx, idx);
            const size_t nbytes = ggml_nbytes(cur);
            const size_t offs = data_off + t_off;

            // Overflow sanity check on the offset arithmetic (same relation the
            // loader uses to validate file bounds).
            if (offs < t_off) {
                fprintf(stderr,
                        "[oracle:offset-overflow] data_off(%zu)+tensor_off(%zu) "
                        "overflowed\n", data_off, t_off);
                std::abort();
            }
            (void) nbytes;
        }
    }

    gguf_free(gguf_ctx);
    // Note: ctx is owned by gguf_ctx when no_alloc? In llama it is freed via the
    // contexts vector; here gguf_free handles the gguf side. The ggml_context is
    // freed by gguf_free when it allocated it, so do not double-free.
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    llama_backend_init();

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        llama_backend_free();
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    // NEW ROUTE: drive the same bytes through the low-level gguf/ggml query APIs
    // and the index-bounds oracle before the anchored model-load call.
    if (setjmp(fuzzing_jmp_buf) == 0) {
        probe_gguf(filename);
    }

    // ANCHOR: keep the reference harness's exact byte-to-API mapping so the
    // recorded PoC still reaches gguf_get_tensor_offset via the loader.
    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        auto *model = llama_load_model_from_file(filename, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}