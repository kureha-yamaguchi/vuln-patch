#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "../common/common.h"

#include <cstdio>
#include <cstring>
#include <tuple>

struct gguf_context;
struct ggml_context;
struct ggml_tensor;

struct gguf_init_params {
    bool no_alloc;
    ggml_context ** ctx;
};

extern "C" gguf_context * gguf_init_from_file(const char *, gguf_init_params);
extern "C" void gguf_free(gguf_context *);
extern "C" void ggml_free(ggml_context *);
extern "C" ggml_tensor * ggml_get_first_tensor(const ggml_context *);
extern "C" ggml_tensor * ggml_get_next_tensor(const ggml_context *, ggml_tensor *);
extern "C" const char * ggml_get_name(const ggml_tensor *);
extern "C" int gguf_find_tensor(const gguf_context *, const char *);

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    struct Backend {
        Backend() { llama_backend_init(); }
        ~Backend() { llama_backend_free(); }
    };
    static Backend backend;

    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE * fp = std::fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        try {
            // Interrogate the name-round-trip assumption using the same raw
            // GGUF file before loading it through the common entry point.
            bool names_round_trip = false;
            ggml_context * tensor_ctx = nullptr;
            gguf_init_params gguf_params = { true, &tensor_ctx };
            gguf_context * gguf = gguf_init_from_file(filename, gguf_params);
            if (gguf) {
                names_round_trip = true;
                for (ggml_tensor * tensor = ggml_get_first_tensor(tensor_ctx);
                     tensor;
                     tensor = ggml_get_next_tensor(tensor_ctx, tensor)) {
                    if (gguf_find_tensor(gguf, ggml_get_name(tensor)) < 0) {
                        names_round_trip = false;
                        break;
                    }
                }
                gguf_free(gguf);
                if (tensor_ctx) {
                    ggml_free(tensor_ctx);
                }
            }

            gpt_params params{};
            params.model = filename;
            params.use_mmap = names_round_trip;
            params.n_gpu_layers = 0;

            auto result = llama_init_from_gpt_params(params);
            if (std::get<1>(result)) {
                llama_free(std::get<1>(result));
            }
            if (std::get<0>(result)) {
                llama_free_model(std::get<0>(result));
            }
        } catch (...) {
            // Malformed models may be rejected with an exception.
        }
    }

    unlink(filename);
    return 0;
}