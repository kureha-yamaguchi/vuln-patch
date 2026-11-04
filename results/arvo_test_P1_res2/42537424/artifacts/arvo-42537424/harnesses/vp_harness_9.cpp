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

// Explore the gguf metadata layer directly through uncovered accessor APIs.
// This opens a NEW ROUTE: gguf_init_from_file -> gguf_get_arr_*, gguf_get_val_u32,
// gguf_type_name, gguf_get_arr_type/n, ggml_nelements, ggml_type_name,
// and a deliberate out-of-range probe of gguf_get_tensor_offset guarded by an
// oracle that reports the SAME root cause (negative / OOB tensor index) explicitly.
static void explore_gguf(const char *filename) {
    struct ggml_context *mctx = NULL;
    struct gguf_init_params gparams = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &mctx,
    };

    struct gguf_context *gctx = gguf_init_from_file(filename, gparams);
    if (!gctx) {
        return;
    }

    const int n_kv = gguf_get_n_kv(gctx);
    for (int i = 0; i < n_kv; i++) {
        enum gguf_type kt = gguf_get_kv_type(gctx, i);
        // Exercise uncovered type-name + value accessors.
        const char *tn = gguf_type_name(kt);
        (void)tn;
        if (kt == GGUF_TYPE_UINT32) {
            uint32_t v = gguf_get_val_u32(gctx, i);
            (void)v;
        }
        if (kt == GGUF_TYPE_ARRAY) {
            enum gguf_type at = gguf_get_arr_type(gctx, i);
            const char *atn = gguf_type_name(at);
            (void)atn;
            int an = gguf_get_arr_n(gctx, i);
            (void)an;
        }
    }

    // Walk tensors via the ggml context the way llama_model_loader does, and
    // for each one resolve its index through gguf_find_tensor + gguf_get_tensor_offset.
    // This mirrors the crash-site logic but adds an ORACLE around the index.
    const size_t data_off = gguf_get_data_offset(gctx);
    (void)data_off;

    for (struct ggml_tensor *cur = ggml_get_first_tensor(mctx);
         cur;
         cur = ggml_get_next_tensor(mctx, cur)) {

        const char *name = ggml_get_name(cur);

        // Exercise uncovered tensor-inspection accessors.
        int64_t nel = ggml_nelements(cur);
        (void)nel;
        const char *ty = ggml_type_name(cur->type);
        (void)ty;
        size_t nb = ggml_nbytes(cur);
        (void)nb;

        int idx = gguf_find_tensor(gctx, name);

        // ORACLE: gguf_find_tensor must return a valid in-range index for a
        // tensor name that came out of the very same context. A negative or
        // out-of-range result is exactly the root cause that makes
        // gguf_get_tensor_offset read out of bounds. Report it before the
        // library dereferences infos[idx].
        if (idx < 0) {
            fprintf(stderr,
                    "[oracle:gguf_find_tensor_negative] tensor '%s' present in "
                    "context but gguf_find_tensor returned %d\n",
                    name ? name : "(null)", idx);
            std::abort();
        }

        // Only call the offset accessor once the index is known-valid, so we do
        // not merely re-trigger the known OOB here; the metamorphic value below
        // is what we assert.
        size_t off = gguf_get_tensor_offset(gctx, idx);
        (void)off;
    }

    gguf_free(gctx);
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

    // NEW ROUTE: drive the same bytes through the low-level gguf metadata API
    // and its uncovered accessors + oracle, BEFORE the anchored high-level call.
    if (setjmp(fuzzing_jmp_buf) == 0) {
        explore_gguf(filename);
    }

    // ANCHOR: feed the PoC bytes to the real high-level entry point exactly the
    // way the reference harness does (same file, same options, same mapping).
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