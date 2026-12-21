#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

// Declared in common/common.cpp; use the HF entry point rather than calling
// llama_load_model_from_file directly.
struct llama_model * llama_load_model_from_hf(
    const char * repo,
    const char * model,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    llama_backend_init();

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.gguf", getpid());

    FILE * fp = fopen(filename, "wb");
    if (!fp) {
        llama_backend_free();
        return 0;
    }

    const bool written = fwrite(data, 1, size, fp) == size;
    const bool closed = fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        llama_backend_free();
        return 0;
    }

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // Inspect the same imported tensor names the model loader will use.
        // Do not reject an unresolved name: that is the condition under test.
        bool name_mismatch = false;
        ggml_context * tensor_ctx = nullptr;
        gguf_init_params init_params{};
        init_params.no_alloc = true;
        init_params.ctx = &tensor_ctx;

        gguf_context * meta = gguf_init_from_file(filename, init_params);
        if (meta) {
            if (tensor_ctx) {
                for (ggml_tensor * tensor = ggml_get_first_tensor(tensor_ctx);
                     tensor;
                     tensor = ggml_get_next_tensor(tensor_ctx, tensor)) {
                    if (ggml_nelements(tensor) > 0 &&
                        gguf_find_tensor(meta, ggml_get_name(tensor)) < 0) {
                        name_mismatch = true;
                    }
                }
            }
            gguf_free(meta);
            if (tensor_ctx) {
                ggml_free(tensor_ctx);
            }
        }

        auto params = llama_model_params{};
        memset(&params, 0, sizeof(params));
        params.use_mmap = false;
        params.check_tensors = name_mismatch;
        params.progress_callback = [](float progress, void * ctx) {
            (void) ctx;
            return progress > 0.50f;
        };

        llama_model * model = llama_load_model_from_hf(
            "ggml-org/models", "fuzz.gguf", filename, nullptr, params);
        if (model) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    llama_backend_free();
    return 0;
}