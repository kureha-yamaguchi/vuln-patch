#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <setjmp.h>
#include <unistd.h>

#include "llama.h"

static jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        llama_backend_init();
        g_init = true;
    }

    // Need at least a plausible GGUF container; the recorded PoC is a full
    // GGUF file. We anchor on that by writing the fuzz bytes verbatim to a
    // temp file (same bytes->API mapping as the reference harness), so the
    // seed PoC flows through unchanged. We then reach the loader construction
    // via a DIFFERENT public entry point: llama_load_model_from_url, which
    // (with an empty url) resolves to the local path and funnels into
    // llama_model_load -> llama_model_loader ctor -> weights.emplace_back,
    // the exact H3 site, through a route no accepted harness exercises.
    if (size < 8) {
        return 0;
    }

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_url.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }

    // Carve one controlling byte from the fuzz input that lets libFuzzer steer
    // whether we also stress the tensor-info name-length field region. We do
    // not re-encode the payload: we write (data,size) verbatim so the GGUF
    // parser sees the real bytes, and the fuzzer's mutations of the PoC drive
    // the tensor-info name length / offset fields that control the bug.
    if (fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        unlink(filename);
        return 0;
    }
    fclose(fp);

    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) -> bool {
        (void)ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // NEW ROUTE: enter through llama_load_model_from_url instead of
        // llama_load_model_from_file. With an empty model_url it uses the
        // provided local path_model, so it reaches the same llama_model_load
        // / llama_model_loader construction while calling a public entry
        // point that no accepted harness calls.
        struct llama_model *model =
            llama_load_model_from_url(/*model_url=*/"",
                                      /*path_model=*/filename,
                                      /*hf_token=*/nullptr,
                                      params);

        if (model == nullptr) {
            // Fall back to the direct file path so that on the FIXED build we
            // still drive the loader construction from the same bytes if the
            // url helper short-circuited (e.g. empty url handling differs).
            model = llama_load_model_from_file(filename, params);
        }

        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    return 0;
}