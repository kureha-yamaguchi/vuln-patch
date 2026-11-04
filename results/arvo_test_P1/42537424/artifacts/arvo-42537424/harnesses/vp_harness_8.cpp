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

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // ---- NEW ROUTE: drive the parsed GGUF state through the public
    // ggml/gguf introspection API directly, mirroring exactly what
    // llama_model_loader's constructor does when it walks tensors and
    // calls gguf_find_tensor -> gguf_get_tensor_offset. We reconstruct
    // that walk through the public API, and add an ORACLE that checks
    // the invariant the crash site assumes (tensor index in bounds)
    // BEFORE calling the unchecked accessor.

    struct ggml_context * ctx = NULL;
    struct gguf_init_params params = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &ctx,
    };

    struct gguf_context * meta = gguf_init_from_file(filename, params);
    if (meta != NULL) {
      // Exercise uncovered KV introspection surface on the same bytes.
      const int n_kv = gguf_get_n_kv(meta);
      for (int i = 0; i < n_kv; i++) {
        enum gguf_type kt = gguf_get_kv_type(meta, i);
        // touch the type-name table (uncovered)
        const char * tn = gguf_type_name(kt);
        (void)tn;
        if (kt == GGUF_TYPE_ARRAY) {
          enum gguf_type at = gguf_get_arr_type(meta, i);   // uncovered
          int an = gguf_get_arr_n(meta, i);                 // uncovered
          (void)at; (void)an;
        } else if (kt == GGUF_TYPE_UINT32) {
          uint32_t v = gguf_get_val_u32(meta, i);           // uncovered
          (void)v;
        }
      }

      const size_t data_off = gguf_get_data_offset(meta);

      // Walk every tensor present in the context exactly as the loader
      // does, but reproduce the find->offset sequence through the public
      // API and guard it with an invariant oracle.
      if (ctx != NULL) {
        for (struct ggml_tensor * cur = ggml_get_first_tensor(ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(ctx, cur)) {

          const char * name = ggml_get_name(cur);           // uncovered

          // Independent introspection that the loader also performs
          // when printing meta (reaches ggml_nelements/ggml_type_name).
          int64_t ne = ggml_nelements(cur);                 // uncovered
          const char * tyn = ggml_type_name(cur->type);     // uncovered
          size_t nb = ggml_nbytes(cur);
          (void)ne; (void)tyn;

          // This is the exact lookup llama_tensor_weight() performs.
          const int tidx = gguf_find_tensor(meta, name);

          // ---- ORACLE: the crash site gguf_get_tensor_offset(ctx, i)
          // blindly indexes ctx->infos[i]. gguf_find_tensor can return
          // a negative "not found" sentinel; llama_tensor_weight passes
          // that straight through. Any correct implementation must have
          // a valid index for a tensor that was just enumerated from the
          // SAME metadata. If it isn't, the subsequent accessor reads
          // out of bounds. Report the invariant violation directly so
          // the evidence survives even on a build where the OOB read is
          // masked.
          if (tidx < 0) {
            fprintf(stderr,
                    "[oracle:gguf-find-missing] enumerated tensor '%s' "
                    "not found by gguf_find_tensor (idx=%d) but about to "
                    "be used as an offset index\n",
                    name ? name : "(null)", tidx);
            std::abort();
          }

          // Mirror the offset computation (public accessor, same as the
          // crash frame) now that the index is validated.
          size_t off = data_off + gguf_get_tensor_offset(meta, tidx);
          // Secondary oracle: a validated tensor's end offset must not
          // wrap. This mirrors the bounds check in llama_tensor_weight.
          if (off + nb < off) {
            fprintf(stderr,
                    "[oracle:offset-overflow] tensor '%s' offset+nbytes "
                    "wraps (off=%zu nb=%zu)\n",
                    name ? name : "(null)", off, nb);
            std::abort();
          }
          (void)off;
        }
      }

      gguf_free(meta);
    }

    // ---- ANCHOR: keep the reference harness's exact byte-to-API
    // mapping so the recorded PoC still drives the original path on the
    // vulnerable build. We only reach here if the direct introspection
    // above did not abort first; on the fixed build this exercises the
    // full loader from the new state we warmed up.
    auto mparams = llama_model_params{};
    memset(&mparams, 0x0, sizeof(struct llama_model_params));
    mparams.use_mmap = false;
    mparams.progress_callback = [](float progress, void *c) {
      (void)c;
      return progress > 0.50;
    };

    auto *model = llama_load_model_from_file(filename, mparams);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}