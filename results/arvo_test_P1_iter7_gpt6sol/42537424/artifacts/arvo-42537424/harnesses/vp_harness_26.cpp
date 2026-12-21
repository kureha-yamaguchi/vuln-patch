#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#if __has_include("common.h")
#include "common.h"
#else
#include "../common/common.h"
#endif
#include "ggml.h"

#include <cstdint>
#include <cstdio>
#include <tuple>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

struct FuzzBackend {
    FuzzBackend() { llama_backend_init(); }
    ~FuzzBackend() { llama_backend_free(); }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    static FuzzBackend backend;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE * fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    const bool written = fwrite(data, 1, size, fp) == size;
    const bool closed = fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    gpt_params params{};
    params.model = filename;
    params.model_url.clear();
    params.hf_repo.clear();
    params.hf_file.clear();
    params.use_mmap = false;
    params.n_gpu_layers = 0;

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // Inspect the imported tensor through GGUF's public API first. A
        // missing name is left to the common model-loading path below; never
        // pass its negative lookup result to gguf_get_tensor_offset here.
        ggml_context * tensor_ctx = nullptr;
        gguf_init_params init_params = {true, &tensor_ctx};
        gguf_context * gguf = gguf_init_from_file(filename, init_params);

        if (gguf != nullptr) {
            if (tensor_ctx != nullptr) {
                for (ggml_tensor * tensor = ggml_get_first_tensor(tensor_ctx);
                     tensor != nullptr;
                     tensor = ggml_get_next_tensor(tensor_ctx, tensor)) {
                    const int64_t elements = ggml_nelements(tensor);
                    if (elements > 0) {
                        const int index =
                            gguf_find_tensor(gguf, ggml_get_name(tensor));
                        if (index >= 0) {
                            volatile size_t offset =
                                gguf_get_tensor_offset(gguf, index);
                            (void) offset;
                        }
                    }
                }
            }
            gguf_free(gguf);
        }
        if (tensor_ctx != nullptr) {
            ggml_free(tensor_ctx);
        }

        auto result = llama_init_from_gpt_params(params);
        llama_context * context = std::get<1>(result);
        llama_model * model = std::get<0>(result);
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