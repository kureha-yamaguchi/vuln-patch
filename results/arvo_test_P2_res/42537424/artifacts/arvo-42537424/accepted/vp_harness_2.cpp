#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <setjmp.h>
#include <unistd.h>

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

    // determine the real file size on disk (what the model loader compares against)
    uint64_t file_size = (uint64_t) size;

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // ---- NEW ROUTE: drive the same GGUF bytes directly through gguf_init_from_file ----
        struct ggml_context * ctx = NULL;
        struct gguf_init_params params = {
            /*.no_alloc = */ true,
            /*.ctx      = */ &ctx,
        };

        struct gguf_context * gguf = gguf_init_from_file(filename, params);
        if (gguf != NULL) {
            const int n_kv = gguf_get_n_kv(gguf);
            (void) gguf_get_version(gguf);

            // touch KV accessors a bit to exercise metadata parsing
            for (int k = 0; k < n_kv; k++) {
                enum gguf_type t = gguf_get_kv_type(gguf, k);
                (void) gguf_type_name(t);
                if (t == GGUF_TYPE_ARRAY) {
                    (void) gguf_get_arr_type(gguf, k);
                    (void) gguf_get_arr_n(gguf, k);
                }
            }

            const uint64_t data_offset = (uint64_t) gguf_get_data_offset(gguf);

            // Walk every tensor in the context. This is exactly the loop that
            // llama_model_loader runs, but reached via gguf directly. The tensor
            // offset accessor reads ctx->infos[tensor_idx] -- the same read that
            // crashed in gguf_get_tensor_offset. We drive it here with the raw
            // fuzzed bytes.
            for (struct ggml_tensor * cur = ggml_get_first_tensor(ctx);
                 cur != NULL;
                 cur = ggml_get_next_tensor(ctx, cur)) {

                const char * name = ggml_get_name(cur);

                // Re-resolve the index the way llama_tensor_weight does.
                const int tensor_idx = gguf_find_tensor(gguf, name);

                // gguf_get_tensor_offset is the crash frame: reach it along the
                // gguf route, not the llama_model_loader route.
                const uint64_t toff = (uint64_t) gguf_get_tensor_offset(gguf, tensor_idx);
                const uint64_t nbytes = (uint64_t) ggml_nbytes(cur);

                const uint64_t offs = data_offset + toff;

                // ---- METAMORPHIC / BOUNDS ORACLE ----
                // Any correct GGUF that the loader accepts must have every tensor's
                // data region fully inside the file. llama_tensor_weight throws on
                // violation; the raw gguf accessors do NOT. Catch overflow and
                // out-of-bounds that a mere "symptom suppression" fix would miss.
                if (offs < data_offset) {
                    fprintf(stderr, "[oracle:gguf_offset_overflow] data_offset(%llu)+tensor_offset(%llu) wrapped\n",
                            (unsigned long long) data_offset, (unsigned long long) toff);
                    std::abort();
                }
                if (offs + nbytes < offs) {
                    fprintf(stderr, "[oracle:gguf_nbytes_overflow] offs(%llu)+nbytes(%llu) wrapped\n",
                            (unsigned long long) offs, (unsigned long long) nbytes);
                    std::abort();
                }
                if (offs + nbytes > file_size) {
                    fprintf(stderr, "[oracle:gguf_tensor_oob] tensor '%s' data [%llu,%llu) exceeds file size %llu\n",
                            name ? name : "(null)",
                            (unsigned long long) offs,
                            (unsigned long long) (offs + nbytes),
                            (unsigned long long) file_size);
                    std::abort();
                }
            }

            gguf_free(gguf);
        }
        if (ctx != NULL) {
            ggml_free(ctx);
        }
    }

    llama_backend_free();
    unlink(filename);
    return 0;
}