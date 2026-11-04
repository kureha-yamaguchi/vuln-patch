#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "llama.h"
#include "ggml.h"

// gguf / ggml declarations used below come from ggml.h (pulled in via llama.h's
// dependency, but we include it explicitly to be safe).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        llama_backend_init();
        inited = true;
    }

    if (size < 8) {
        return 0;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY: write the raw
    // fuzz bytes to a file and hand that path to the GGUF parser, with no
    // prefix consumed and no re-encoding. The recorded PoC therefore remains a
    // valid seed that reaches gguf_init_from_file verbatim.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    // NEW ROUTE: instead of going through llama_load_model_from_file (which is
    // what every accepted harness in this set does), drive the bytes directly
    // through the producer gguf_init_from_file and then interrogate the parsed
    // context ourselves. This reaches the exact upstream half of the root cause
    // (H6): gguf_init_from_file copies tensor-info names into the 64-byte
    // ggml_tensor::name with truncation and never rejects names >= GGML_MAX_NAME.
    struct ggml_context *ctx = NULL;
    struct gguf_init_params params;
    params.no_alloc = true;
    params.ctx      = &ctx;

    struct gguf_context *gguf = gguf_init_from_file(filename, params);

    if (gguf != NULL && ctx != NULL) {
        // ORACLE: a correct implementation must preserve the invariant that
        // llama_tensor_weight depends on -- every ggml tensor built from this
        // GGUF context must have a name that round-trips through
        // gguf_find_tensor. The crash exists precisely because this can fail
        // (truncated name no longer matches the stored info name -> index -1 ->
        // out-of-bounds read in gguf_get_tensor_offset). We check it here,
        // BEFORE forwarding the index to gguf_get_tensor_offset, so that on a
        // FIXED build (where gguf_init_from_file is supposed to reject such
        // names) this harness simply explores, and on a build where the
        // producer still accepts the malformed name we surface the broken
        // invariant as a distinct finding rather than the raw ASAN overflow.
        for (struct ggml_tensor *cur = ggml_get_first_tensor(ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(ctx, cur)) {

            const char *tname = ggml_get_name(cur);
            if (tname == NULL) {
                continue;
            }

            const int idx = gguf_find_tensor(gguf, tname);

            if (idx < 0) {
                // The ggml tensor's name does not map back to any gguf tensor
                // info -- exactly the precondition that makes
                // gguf_get_tensor_offset(gguf, idx) read out of bounds. This is
                // the root-cause invariant being violated at the PRODUCER site.
                fprintf(stderr,
                        "[oracle:name-roundtrip] ggml tensor name '%s' has no "
                        "matching gguf info (gguf_find_tensor -> %d); "
                        "gguf_init_from_file accepted a name that does not "
                        "round-trip -- llama_tensor_weight would index "
                        "ctx->infos[-1]\n",
                        tname, idx);
                std::abort();
            }

            // Index is in-range according to the producer: now confirm the
            // consumer-side getters agree. These forward the validated index to
            // the very helper named in the crash (gguf_get_tensor_offset). On a
            // correct implementation this is a safe in-range access.
            const int n_t = gguf_get_n_kv(gguf); // touch a getter too
            (void)n_t;
            const size_t off  = gguf_get_tensor_offset(gguf, idx);
            const size_t base = gguf_get_data_offset(gguf);
            (void)off;
            (void)base;
        }

        gguf_free(gguf);
        ggml_free(ctx);
    } else if (gguf != NULL) {
        gguf_free(gguf);
    } else if (ctx != NULL) {
        ggml_free(ctx);
    }

    unlink(filename);
    return 0;
}