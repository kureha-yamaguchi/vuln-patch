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

// Direct GGUF-inspection route: parse the same bytes through the public gguf API
// and interrogate tensor offsets the way llama_tensor_weight does, BEFORE the
// anchored llama_load_model_from_file call. This exercises gguf_get_tensor_offset /
// gguf_get_data_offset / ggml_nbytes / ggml_get_first_tensor directly and checks the
// in-bounds invariant that the crashing frame assumes.
static void explore_gguf(const char *filename, size_t file_size) {
  struct ggml_context *ctx = NULL;
  struct gguf_init_params params = {
      /*.no_alloc = */ true,
      /*.ctx      = */ &ctx,
  };

  struct gguf_context *gguf = gguf_init_from_file(filename, params);
  if (!gguf) {
    return;
  }

  const size_t data_offset = gguf_get_data_offset(gguf);
  const int n_kv = gguf_get_n_kv(gguf);
  (void)n_kv;
  const int version = gguf_get_version(gguf);
  (void)version;

  if (ctx) {
    // Walk the context's tensors exactly like the model loader does.
    for (struct ggml_tensor *cur = ggml_get_first_tensor(ctx); cur;
         cur = ggml_get_next_tensor(ctx, cur)) {
      const char *name = ggml_get_name(cur);
      if (!name) {
        continue;
      }

      // gguf_find_tensor can return a negative index for a name not present in
      // the gguf header; llama_tensor_weight passes that index straight into
      // gguf_get_tensor_offset without validation. Reproduce that lookup and
      // interrogate the offset along this direct public-API route.
      const int tensor_idx = gguf_find_tensor(gguf, name);

      if (tensor_idx < 0) {
        // Oracle: the loader will index ctx->infos[tensor_idx] with a negative
        // index -> this is exactly the root-cause out-of-bounds read. Report it
        // as a disagreement no sanitizer phrasing would explain on its own.
        fprintf(stderr,
                "[oracle:neg_tensor_idx] gguf_find_tensor returned %d for a "
                "tensor present in the ggml context '%s'\n",
                tensor_idx, name);
        // Do not dereference ourselves; let the anchored path do the unsafe read.
        continue;
      }

      const size_t toff = gguf_get_tensor_offset(gguf, tensor_idx);
      const size_t nbytes = ggml_nbytes(cur);
      const size_t offs = data_offset + toff;

      // Oracle: the llama_tensor_weight constructor asserts offs+nbytes lies
      // within the file bounds. A correct gguf + file pair must satisfy the
      // no-overflow and in-range relation. Flag genuine violations.
      if (offs + nbytes < offs) {
        fprintf(stderr,
                "[oracle:offset_overflow] tensor '%s' offs=%zu nbytes=%zu "
                "overflows size_t\n",
                name, offs, nbytes);
      } else if (offs + nbytes > file_size) {
        // This mirrors the loader's own runtime_error condition; it is an
        // expected rejection, not an oracle failure, so only note it.
        (void)offs;
      }
    }
  }

  gguf_free(gguf);
}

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

  // NEW ROUTE: drive the exact PoC bytes through the public gguf inspection API
  // before the anchored model-load call, exercising tensor-offset lookups
  // directly. On the fixed build (where the known crash is gone) this keeps
  // running and lets the fuzzer explore from here.
  if (setjmp(fuzzing_jmp_buf) == 0) {
    explore_gguf(filename, (size_t)size);
  }

  // ANCHOR: same byte-to-API mapping as the reference harness.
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