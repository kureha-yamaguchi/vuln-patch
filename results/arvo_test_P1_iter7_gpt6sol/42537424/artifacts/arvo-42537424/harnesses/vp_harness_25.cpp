#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "../common/common.h"
#include "../ggml/include/gguf.h"
#include <cstdio>
#include <cstdlib>
#include <tuple>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE * fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    // Preserve the seed's complete GGUF, including its tensor-name lengths.
    fwrite(data, size, 1, fp);
    fclose(fp);

    gpt_params params{};
    params.model = filename; // Default URL and HF selections remain empty.

    if (setjmp(fuzzing_jmp_buf) == 0) {
        static const bool backend_initialized = [] {
            llama_backend_init();
            std::atexit(llama_backend_free);
            return true;
        }();
        (void) backend_initialized;

        // Exercise the GGUF metadata-array path on these bytes before the
        // common model-initialization entry point reaches the tensor table.
        gguf_init_params gguf_params = { true, nullptr };
        gguf_context * gguf = gguf_init_from_file(filename, gguf_params);
        if (gguf) {
            const int n_kv = gguf_get_n_kv(gguf);
            for (int i = 0; i < n_kv; ++i) {
                if (gguf_get_kv_type(gguf, i) != GGUF_TYPE_ARRAY) {
                    continue;
                }
                const gguf_type element_type = gguf_get_arr_type(gguf, i);
                const int count = gguf_get_arr_n(gguf, i);
                if (element_type == GGUF_TYPE_STRING && count > 0) {
                    const char * first = gguf_get_arr_str(gguf, i, 0);
                    if (first) {
                        volatile char observed = first[0];
                        (void) observed;
                    }
                }
            }
            gguf_free(gguf);
        }

        auto result = llama_init_from_gpt_params(params);
        if (std::get<1>(result)) {
            llama_free(std::get<1>(result));
        }
        if (std::get<0>(result)) {
            llama_free_model(std::get<0>(result));
        }
    }

    unlink(filename);
    return 0;
}