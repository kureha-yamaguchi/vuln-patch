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

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // ------------------------------------------------------------------
    // NEW ROUTE: independently parse the GGUF metadata exactly the way
    // llama_model_loader does (no_alloc = true), then directly drive the
    // gguf tensor-offset accessors that underlie the crash site. This
    // exercises gguf_find_tensor + gguf_get_tensor_offset + ggml_nbytes
    // along a path the generic model loader does not take by itself, and
    // adds an invariant oracle on the relation llama_tensor_weight trusts.
    // ------------------------------------------------------------------
    struct ggml_context * meta_ctx = NULL;
    struct gguf_init_params gparams = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &meta_ctx,
    };

    struct gguf_context * gguf = gguf_init_from_file(filename, gparams);
    if (gguf != NULL && meta_ctx != NULL) {
      const size_t data_off = gguf_get_data_offset(gguf);

      // Walk the tensors the same way the loader walks them. For each
      // tensor, find its gguf index by name and read back the offset.
      // The crash root cause is that gguf_get_tensor_offset indexes
      // ctx->infos[i] with no bounds check on i; here we probe whether
      // name-based lookup and ggml context iteration agree, which is the
      // assumption llama_tensor_weight makes when it uses the result of
      // gguf_find_tensor as an index.
      int walked = 0;
      for (struct ggml_tensor * cur = ggml_get_first_tensor(meta_ctx);
           cur != NULL;
           cur = ggml_get_next_tensor(meta_ctx, cur)) {
        const char * name = ggml_get_name(cur);

        // This mirrors llama_tensor_weight's first two lines exactly.
        const int tidx = gguf_find_tensor(gguf, name);

        // ORACLE: a correct implementation that returns a tensor from
        // the ggml context must be able to find that same tensor by name
        // in the gguf context. If gguf_find_tensor returns a negative
        // index while the ggml context yields the tensor, the two views
        // of the file disagree -- which is precisely the condition that
        // lets gguf_get_tensor_offset index out of bounds.
        if (tidx < 0) {
          fprintf(stderr,
                  "[oracle:gguf_find_tensor] ggml tensor '%s' not found "
                  "in gguf context (idx=%d)\n",
                  name ? name : "(null)", tidx);
          std::abort();
        }

        // Replicate the offset arithmetic from llama_tensor_weight so we
        // reach gguf_get_tensor_offset on this independent route.
        const size_t toff = gguf_get_tensor_offset(gguf, tidx);
        const size_t offs = data_off + toff;
        const size_t nb   = ggml_nbytes(cur);

        // ORACLE: overflow check consistency. llama_tensor_weight relies
        // on (offs + nbytes) not wrapping around; flag a genuine wrap.
        if (offs + nb < offs) {
          fprintf(stderr,
                  "[oracle:offset_overflow] tensor '%s' offset(%zu)+"
                  "nbytes(%zu) overflows\n",
                  name ? name : "(null)", offs, nb);
          std::abort();
        }

        if (++walked > 1 << 20) {
          break;
        }
      }

      gguf_free(gguf);
    }
    if (meta_ctx != NULL) {
      ggml_free(meta_ctx);
    }

    // ------------------------------------------------------------------
    // ANCHOR: drive the same bytes through the public model loader, the
    // path the recorded PoC was shaped for. On the vulnerable build this
    // reproduces the known heap-buffer-overflow; on the fixed build the
    // new route above runs first and the loader runs to completion.
    // ------------------------------------------------------------------
    auto params = llama_model_default_params();
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
      (void)ctx;
      return progress > 0.50f;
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