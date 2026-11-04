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
    // NEW ROUTE: drive the same bytes through the low-level gguf public API
    // before the anchored llama_load_model_from_file call. This opens
    // gguf_init_from_file / gguf_get_* accessors as an independent entry
    // path into the touched region, and lets us run an oracle on the
    // exact relation llama_tensor_weight relies on.
    struct ggml_context *gctx = NULL;
    struct gguf_init_params gparams;
    gparams.no_alloc = true;
    gparams.ctx = &gctx;

    struct gguf_context *gguf = gguf_init_from_file(filename, gparams);
    if (gguf != NULL) {
      // Mirror the llama_model_loader tensor-index loop using the public
      // ggml/gguf API. For each tensor present in the context, resolve its
      // name back to a gguf tensor index exactly as llama_tensor_weight does
      // via gguf_find_tensor, then read the offset via gguf_get_tensor_offset.
      size_t data_off = gguf_get_data_offset(gguf);
      (void)data_off;

      if (gctx != NULL) {
        for (struct ggml_tensor *cur = ggml_get_first_tensor(gctx);
             cur != NULL;
             cur = ggml_get_next_tensor(gctx, cur)) {
          const char *name = ggml_get_name(cur);

          // Oracle: a well-formed context must be able to resolve every
          // tensor that it enumerated. If gguf_find_tensor cannot find a
          // tensor the context just handed us, then the subsequent
          // gguf_get_tensor_offset(gguf, -1) in llama_tensor_weight is an
          // out-of-bounds read. Report the disagreement explicitly so a
          // fix that merely masks the crash symptom is still caught.
          int idx = gguf_find_tensor(gguf, name);
          if (idx < 0) {
            fprintf(stderr,
                    "[oracle:tensor-index] enumerated tensor '%s' not found "
                    "by gguf_find_tensor (idx=%d) -> OOB tensor-offset read\n",
                    name ? name : "(null)", idx);
            std::abort();
          }

          // Exercise the offset accessor along the legitimate index too,
          // plus a few sibling accessors to widen coverage of the region.
          size_t off = gguf_get_tensor_offset(gguf, idx);
          (void)off;
          int64_t nel = ggml_nelements(cur);
          size_t nb = ggml_nbytes(cur);
          const char *tn = ggml_type_name(cur->type);
          (void)nel; (void)nb; (void)tn;
        }
      }

      // Walk kv metadata through public accessors (sibling surface).
      int n_kv = gguf_get_n_kv(gguf);
      for (int k = 0; k < n_kv; k++) {
        enum gguf_type t = gguf_get_kv_type(gguf, k);
        (void)gguf_type_name(t);
        if (t == GGUF_TYPE_ARRAY) {
          (void)gguf_get_arr_type(gguf, k);
          (void)gguf_get_arr_n(gguf, k);
        }
      }
      (void)gguf_get_version(gguf);

      gguf_free(gguf);
    }
    if (gctx != NULL) {
      ggml_free(gctx);
    }

    // ANCHOR: feed the exact PoC bytes to the high-level API the same way
    // the reference harness does, reproducing the known path into
    // llama_tensor_weight / gguf_get_tensor_offset.
    auto params = llama_model_params{};
    memset(&params, 0x0, sizeof(struct llama_model_params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
      (void)ctx;
      return progress > 0.50;
    };

    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}