#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <setjmp.h>

#include "llama.h"
#include "ggml.h"

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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
        // -------------------------------------------------------------------
        // NEW ROUTE: drive the SAME bytes through the GGUF C-level public API
        // directly, before the anchored model load. This exercises
        // gguf_init_from_file -> gguf_get_tensor_offset / gguf_get_data_offset
        // without going through llama_model_loader, and probes the very
        // indexing assumption that the crash frame violates.
        // -------------------------------------------------------------------
        struct ggml_context *gctx = NULL;
        struct gguf_init_params gp = {
            /*.no_alloc = */ true,
            /*.ctx      = */ &gctx,
        };
        struct gguf_context *meta = gguf_init_from_file(filename, gp);
        if (meta != NULL) {
            const int n_kv = gguf_get_n_kv(meta);
            (void) gguf_get_version(meta);
            const size_t data_off = gguf_get_data_offset(meta);

            // Walk every KV pair, forcing type-dependent accessors so that
            // malformed arrays / scalar-type confusion get exercised.
            for (int k = 0; k < n_kv; k++) {
                enum gguf_type t = gguf_get_kv_type(meta, k);
                (void) gguf_type_name(t);
                if (t == GGUF_TYPE_ARRAY) {
                    (void) gguf_get_arr_type(meta, k);
                    (void) gguf_get_arr_n(meta, k);
                } else if (t == GGUF_TYPE_UINT32) {
                    (void) gguf_get_val_u32(meta, k);
                }
            }

            // ---------------------------------------------------------------
            // Walk the tensors via the ggml_context the GGUF loader populated,
            // mirroring what llama_model_loader does, but at the C API level.
            // For each tensor name we resolve its index with gguf_find_tensor
            // and read its offset with gguf_get_tensor_offset -- the exact
            // call pair from the crash frame.
            //
            // ORACLE: gguf_find_tensor must return a valid in-range index for
            // any name that came out of the same context. If it returns a
            // negative index (or one >= the tensor count) and that value is
            // still fed into gguf_get_tensor_offset (as the vulnerable
            // llama_tensor_weight does), that is the sibling bug: an
            // out-of-bounds read sized exactly like the reported one.
            // ---------------------------------------------------------------
            long n_seen = 0;
            for (struct ggml_tensor *cur = ggml_get_first_tensor(gctx);
                 cur != NULL;
                 cur = ggml_get_next_tensor(gctx, cur)) {
                const char *name = ggml_get_name(cur);
                (void) ggml_type_name(cur->type);
                (void) ggml_nelements(cur);
                size_t nb = ggml_nbytes(cur);

                int ti = gguf_find_tensor(meta, name);
                if (ti < 0) {
                    // The name is present in the context the loader built, yet
                    // the GGUF index lookup failed. The vulnerable path would
                    // index infos[-1]; report the invariant violation instead
                    // of silently OOB-reading.
                    fprintf(stderr,
                            "[oracle:find_tensor_negative] tensor '%s' present "
                            "in context but gguf_find_tensor returned %d\n",
                            name ? name : "(null)", ti);
                    std::abort();
                }

                // Mirror llama_tensor_weight's offset computation; reaching the
                // crash frame directly through the C API.
                size_t off = data_off + gguf_get_tensor_offset(meta, ti);

                // Oracle on the overflow / bounds relation the constructor
                // checks: off + nbytes must not wrap around.
                if (off + nb < off) {
                    fprintf(stderr,
                            "[oracle:offset_overflow] tensor '%s' offset "
                            "overflow (off=%zu nb=%zu)\n",
                            name ? name : "(null)", off, nb);
                    std::abort();
                }
                n_seen++;
            }
            (void) n_seen;

            gguf_free(meta);
        }

        // -------------------------------------------------------------------
        // ANCHOR: reproduce the reference harness byte-to-API mapping exactly,
        // so the recorded PoC still reaches llama_tensor_weight /
        // gguf_get_tensor_offset on the vulnerable build. On a fixed build,
        // this returns cleanly and the fuzzer keeps exploring the GGUF route
        // opened above.
        // -------------------------------------------------------------------
        auto params = llama_model_params{};
        memset(&params, 0x0, sizeof(struct llama_model_params));
        params.use_mmap = false;
        params.progress_callback = [](float progress, void *ctx) {
            (void)ctx;
            return progress > 0.50;
        };

        llama_model *model = llama_load_model_from_file(filename, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}