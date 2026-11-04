#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <setjmp.h>
#include <unistd.h>

#include "llama.h"
#include "ggml.h"

jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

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

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // ---- NEW ROUTE: parse the same bytes through the raw gguf API ----
        // This mirrors exactly what llama_model_loader does internally
        // (gguf_init_from_file -> ggml_get_first_tensor loop -> gguf_find_tensor
        //  -> gguf_get_tensor_offset) but lets us assert the index invariant
        // that llama_tensor_weight blindly trusts.
        struct ggml_context * ctx = NULL;
        struct gguf_init_params gparams = {
            /*.no_alloc = */ true,
            /*.ctx      = */ &ctx,
        };

        struct gguf_context * meta = gguf_init_from_file(filename, gparams);
        if (meta != NULL && ctx != NULL) {
            const int    n_kv      = gguf_get_n_kv(meta);
            const int    version   = gguf_get_version(meta);
            const size_t data_off  = gguf_get_data_offset(meta);
            (void) version;
            (void) data_off;

            // Exercise the metadata accessors over every KV pair.
            for (int k = 0; k < n_kv; k++) {
                enum gguf_type kt = gguf_get_kv_type(meta, k);
                (void) gguf_type_name(kt);
                if (kt == GGUF_TYPE_ARRAY) {
                    (void) gguf_get_arr_type(meta, k);
                    (void) gguf_get_arr_n(meta, k);
                } else if (kt == GGUF_TYPE_UINT32) {
                    (void) gguf_get_val_u32(meta, k);
                }
            }

            // Walk the tensors exactly like the loader does and probe the
            // dangerous find->offset path with an explicit bounds oracle.
            for (struct ggml_tensor * cur = ggml_get_first_tensor(ctx);
                 cur != NULL;
                 cur = ggml_get_next_tensor(ctx, cur)) {

                const char * name = ggml_get_name(cur);

                // This is the exact value llama_tensor_weight feeds (unchecked)
                // into gguf_get_tensor_offset.
                const int tensor_idx = gguf_find_tensor(meta, name);

                // ORACLE: the loader assumes every enumerated tensor resolves
                // to a valid, in-range gguf info index. If it does not, the
                // subsequent gguf_get_tensor_offset(meta, tensor_idx) performs
                // an out-of-bounds read of ctx->infos[tensor_idx] -- the root
                // cause. Catch the violated precondition before the raw read.
                if (tensor_idx < 0) {
                    fprintf(stderr,
                            "[oracle:tensor-idx-negative] enumerated tensor '%s' "
                            "not found in gguf metadata (idx=%d)\n",
                            name ? name : "(null)", tensor_idx);
                    std::abort();
                }

                // Cross-check consistency of tensor metadata we can see.
                (void) ggml_nelements(cur);
                (void) ggml_nbytes(cur);
                (void) ggml_type_name(cur->type);

                // If the index is valid this is safe and mirrors the loader.
                (void) gguf_get_tensor_offset(meta, tensor_idx);
            }

            gguf_free(meta);
        } else if (meta != NULL) {
            gguf_free(meta);
        }
        if (ctx != NULL) {
            ggml_free(ctx);
        }

        // ---- ANCHOR: reproduce the original path through the public API ----
        auto params = llama_model_params{};
        memset(&params, 0x0, sizeof(struct llama_model_params));
        params.use_mmap = false;
        params.progress_callback = [](float progress, void *c) {
            (void)c;
            return progress > 0.50;
        };

        auto *model = llama_load_model_from_file(filename, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}