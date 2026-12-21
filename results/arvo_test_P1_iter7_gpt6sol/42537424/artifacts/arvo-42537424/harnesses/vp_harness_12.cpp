#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "../common/common.h"
#include <cstdio>
#include <tuple>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const bool backend_initialized = [] {
        llama_backend_init();
        return true;
    }();
    (void) backend_initialized;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // Examine the same GGUF-to-ggml name mapping that the model loader
        // subsequently relies on, without passing an unresolved index to
        // gguf_get_tensor_offset.
        ggml_context *tensor_ctx = nullptr;
        gguf_init_params init_params = {true, &tensor_ctx};
        gguf_context *gguf = gguf_init_from_file(filename, init_params);
        if (gguf != nullptr) {
            for (ggml_tensor *tensor = ggml_get_first_tensor(tensor_ctx);
                 tensor != nullptr;
                 tensor = ggml_get_next_tensor(tensor_ctx, tensor)) {
                const int index = gguf_find_tensor(
                    gguf, ggml_get_name(tensor));
                if (index >= 0) {
                    (void) gguf_get_tensor_offset(gguf, index);
                }
            }
            gguf_free(gguf);
            ggml_free(tensor_ctx);
        }

        gpt_params params;
        params.model = filename;
        params.use_mmap = false;

        auto result = llama_init_from_gpt_params(params);
        llama_context *context = std::get<1>(result);
        llama_model *model = std::get<0>(result);
        if (context != nullptr) {
            llama_free(context);
        }
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    return 0;
}