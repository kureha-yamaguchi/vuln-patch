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
  static bool initialized = false;
  if (!initialized) {
    llama_backend_init();
    initialized = true;
  }

  // Write the raw fuzz bytes to a temp file EXACTLY as the reference harness
  // does: no prefix consumed, no re-encoding, so the recorded PoC remains a
  // valid seed that still reaches the anchored crash site.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  if (size) {
    fwrite(data, size, 1, fp);
  }
  fclose(fp);

  // -------------------------------------------------------------------------
  // NEW ROUTE: drive the same bytes directly through gguf_init_from_file
  // (the producer half of the root cause: it allocates the infos array and
  // copies tensor-info names into the 64-byte ggml_tensor::name with silent
  // truncation). We walk every parsed tensor and re-check the assumption
  // llama_tensor_weight trusts: that each ggml tensor name round-trips back
  // to a valid gguf index. If it does not, that is the sibling bug upstream
  // of the consumer, so we report it via an oracle BEFORE the anchored call.
  // -------------------------------------------------------------------------
  if (setjmp(fuzzing_jmp_buf) == 0) {
    struct ggml_context *meta_ctx = NULL;
    struct gguf_init_params gparams = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &meta_ctx,
    };

    struct gguf_context *gctx = gguf_init_from_file(filename, gparams);
    if (gctx != NULL) {
      const size_t data_off = gguf_get_data_offset(gctx);
      (void)data_off;
      (void)gguf_get_version(gctx);

      // Walk the tensors exactly the way llama_model_loader's main-file loop
      // does, but validate the name->index round-trip the loader assumes.
      if (meta_ctx != NULL) {
        for (struct ggml_tensor *cur = ggml_get_first_tensor(meta_ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(meta_ctx, cur)) {
          const char *name = ggml_get_name(cur);

          // This is the exact lookup llama_tensor_weight performs. In the
          // vulnerable code gguf_get_tensor_offset(gctx, idx) is called with
          // this idx unconditionally. If idx < 0 the stored tensor name did
          // not round-trip through the gguf info table (e.g. it was truncated
          // from a >=64-byte info name) — the root-cause assumption is broken.
          const int idx = gguf_find_tensor(gctx, name);

          if (idx < 0) {
            // Oracle: a correctly-built gguf context MUST contain an info
            // entry for every ggml tensor it produced. A negative index here
            // means the producer accepted a name that the consumer cannot
            // resolve — the very condition that makes gguf_get_tensor_offset
            // read ctx->infos[-1]. Report it instead of letting the OOB read
            // happen silently.
            fprintf(stderr,
                    "[oracle:gguf_name_roundtrip] ggml tensor name '%s' "
                    "does not resolve to a gguf tensor index (got %d)\n",
                    name ? name : "(null)", idx);
            std::abort();
          }

          // idx is valid: exercise the forwarding getters on the real,
          // in-bounds index — reaches gguf_get_tensor_offset through a path
          // no accepted harness drives directly.
          const size_t off = gguf_get_tensor_offset(gctx, idx);
          (void)off;
        }
      }

      gguf_free(gctx);
      // meta_ctx was created with no_alloc + &ctx; it is owned here, free it.
      if (meta_ctx != NULL) {
        ggml_free(meta_ctx);
      }
    }
  }

  // -------------------------------------------------------------------------
  // ANCHOR: feed the identical bytes to the public loader the same way the
  // reference harness does, so the recorded PoC still reaches the original
  // crash site (llama_tensor_weight -> gguf_get_tensor_offset) on the
  // vulnerable build, and on the fixed build the full new route above runs.
  // -------------------------------------------------------------------------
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

  unlink(filename);
  return 0;
}