#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

// Declaration of the HF entry point (lives in common/common.h; declare it here
// to avoid depending on a header path we cannot see). This is the H4 route:
// llama_load_model_from_hf -> llama_load_model_from_url -> llama_load_model_from_file
// -> llama_model_load -> llama_model_loader -> llama_tensor_weight -> gguf_get_tensor_offset.
struct llama_model * llama_load_model_from_hf(
        const char * repo,
        const char * model,
        const char * path_model,
        const char * hf_token,
        const struct llama_model_params & params);

jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        llama_backend_init();
        g_init = true;
    }

    if (size < 4) {
        return 0;
    }

    // ------------------------------------------------------------------
    // Build the container the H4 route expects to see at path_model.
    //
    // We keep the reference harness's bytes->file mapping EXACTLY: the full
    // (data,size) blob is the GGUF file content, written verbatim to the path
    // that the HF loader will treat as its already-downloaded local model.
    // The recorded PoC (a complete GGUF) therefore remains a valid seed, and
    // its truncated-name tensor info still drives llama_tensor_weight ->
    // gguf_get_tensor_offset through this *different* public entry point.
    //
    // We additionally splice the GGUF magic/version at the head so that even a
    // heavily-mutated input still enters the GGUF dialect rather than being
    // rejected by magic mismatch, keeping the fuzzer inside the right branch.
    // ------------------------------------------------------------------
    size_t buflen = size;
    uint8_t *buf = (uint8_t *) malloc(buflen);
    if (!buf) {
        return 0;
    }
    memcpy(buf, data, buflen);

    // Force the GGUF magic ("GGUF") and a plausible version so the loader keeps
    // parsing. The rest (n_tensors, tensor-info name length / bytes, n_dims,
    // offsets, split KV) is left fully fuzzer-controlled — including the
    // oversized tensor-info name that triggers the -1 index.
    if (buflen >= 4) {
        buf[0] = 'G'; buf[1] = 'G'; buf[2] = 'U'; buf[3] = 'F';
    }
    if (buflen >= 8) {
        // version 3, little-endian; leave untouched if fuzzer already set it
        // only when the field is obviously not 1/2/3 to avoid clobbering
        uint32_t ver;
        memcpy(&ver, buf + 4, 4);
        if (ver != 1 && ver != 2 && ver != 3) {
            buf[4] = 3; buf[5] = 0; buf[6] = 0; buf[7] = 0;
        }
    }

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_hf.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, buflen, 1, fp);
    fclose(fp);
    free(buf);

    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50f;
    };

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // H4 route: enter via the HuggingFace public API.  path_model points at
        // the local temp GGUF, so llama_load_model_from_url treats it as the
        // already-present download and funnels straight into the same loader /
        // llama_tensor_weight construction that owns the unvalidated gguf index.
        // repo/model are fixed constants; the GGUF bytes are fuzzer-owned.
        struct llama_model *model = llama_load_model_from_hf(
            "fuzz-org/fuzz-model",
            "model.gguf",
            filename,
            /*hf_token=*/nullptr,
            params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    return 0;
}