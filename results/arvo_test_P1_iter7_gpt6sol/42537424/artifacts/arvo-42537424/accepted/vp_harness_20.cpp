#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

struct llama_model * llama_load_model_from_hf(
    const char * repo,
    const char * model,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

static jmp_buf fuzzing_jmp_buf;
static volatile unsigned metadata_observation;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    llama_backend_init();

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE * fp = fopen(filename, "wb");
    if (!fp) {
        llama_backend_free();
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    auto params = llama_model_params{};
    memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void * ctx) {
        (void) ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // Inspect metadata from the same unmodified file before either
        // model-loading entry point consumes it.
        gguf_init_params gguf_params = { true, nullptr };
        gguf_context * metadata = gguf_init_from_file(filename, gguf_params);
        if (metadata) {
            const int n_kv = gguf_get_n_kv(metadata);
            for (int i = 0; i < n_kv && i < 64; ++i) {
                const gguf_type type = gguf_get_kv_type(metadata, i);
                metadata_observation = static_cast<unsigned>(type);
                if (type == GGUF_TYPE_UINT32) {
                    metadata_observation = gguf_get_val_u32(metadata, i);
                }
            }
            gguf_free(metadata);
        }

        // The existing file is the test-controlled cache. Keep network
        // fallback local and fast if this build attempts a download.
        setenv("https_proxy", "http://127.0.0.1:1", 1);
        setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);

        llama_model * model = llama_load_model_from_hf(
            "ggml-org/models",
            "tinyllama-1.1b/ggml-model-f16.gguf",
            filename,
            nullptr,
            params);
        if (model) {
            llama_free_model(model);
        }

        // Some builds cannot use the HF download path. Preserve the
        // reference harness's exact bytes-to-file-to-loader mapping.
        model = llama_load_model_from_file(filename, params);
        if (model) {
            llama_free_model(model);
        }
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}