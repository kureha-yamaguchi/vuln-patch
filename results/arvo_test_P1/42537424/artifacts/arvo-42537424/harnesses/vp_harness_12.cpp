#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

  // ---------------------------------------------------------------
  // NEW ROUTE: inspect the GGUF metadata directly via the ggml gguf
  // reader BEFORE driving the anchored model-load path. This exercises
  // gguf_init_from_file + the tensor/offset accessors on the same
  // parsed state, and adds an oracle around gguf_get_tensor_offset:
  // the root cause is llama_tensor_weight indexing ctx->infos with the
  // result of gguf_find_tensor without validating that index against
  // the number of tensors the gguf header actually allocated. We walk
  // the same relationship here and assert it holds.
  // ---------------------------------------------------------------
  if (setjmp(fuzzing_jmp_buf) == 0) {
    struct ggml_context *meta_ctx = NULL;
    struct gguf_init_params gp = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &meta_ctx,
    };

    struct gguf_context *gctx = gguf_init_from_file(filename, gp);
    if (gctx != NULL) {
      const int n_kv = gguf_get_n_kv(gctx);
      (void)n_kv;
      (void)gguf_get_version(gctx);
      const size_t data_off = gguf_get_data_offset(gctx);
      (void)data_off;

      // Walk the tensors the way llama_model_loader does: for each
      // tensor in the ggml context, look up its name in the gguf
      // context and read its offset. This is exactly the relationship
      // that overflows in llama_tensor_weight.
      if (meta_ctx != NULL) {
        for (struct ggml_tensor *cur = ggml_get_first_tensor(meta_ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(meta_ctx, cur)) {
          const char *name = ggml_get_name(cur);
          if (name == NULL) {
            continue;
          }
          const int tidx = gguf_find_tensor(gctx, name);

          // Oracle: gguf_find_tensor must return a valid in-range
          // index for a tensor that the ggml context derived FROM this
          // same gguf context. A negative or out-of-range index here
          // is precisely the precondition that lets llama_tensor_weight
          // read out of bounds in gguf_get_tensor_offset. Any correct
          // implementation keeps these two tensor tables in sync.
          if (tidx < 0) {
            fprintf(stderr,
                    "[oracle:tensor-index] gguf_find_tensor returned %d "
                    "for tensor '%s' present in the gguf-derived context\n",
                    tidx, name);
            std::abort();
          }

          // Reaching gguf_get_tensor_offset through the validated index;
          // on a corrupted file where tidx is in range but the stored
          // offset + nbytes exceeds the file we still exercise the
          // accessor the crash frame names.
          const size_t off = gguf_get_tensor_offset(gctx, tidx);
          const size_t nb = ggml_nbytes(cur);
          const size_t total = data_off + off;
          // Overflow relation mirrored from llama_tensor_weight.
          if (total + nb < total) {
            fprintf(stderr,
                    "[oracle:offset-overflow] data_off(%zu)+off(%zu)+nb(%zu) "
                    "wraps for tensor '%s'\n",
                    data_off, off, nb, name);
            std::abort();
          }
          (void)ggml_type_name(cur->type);
          (void)ggml_nelements(cur);
        }
      }

      gguf_free(gctx);
    }
    if (meta_ctx != NULL) {
      ggml_free(meta_ctx);
    }
  }

  // ---------------------------------------------------------------
  // ANCHOR: feed the exact same bytes to the reference API the same
  // way the original fuzz target does, so the recorded PoC still drives
  // llama_model_loader -> llama_tensor_weight -> gguf_get_tensor_offset.
  // ---------------------------------------------------------------
  auto params = llama_model_params{};
  memset(&params, 0x0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();

  unlink(filename);
  return 0;
}