#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

// GGML C API we drive directly to open a new route into gguf_* accessors.
extern "C" {
struct ggml_context;
struct gguf_context;
struct gguf_init_params {
    bool no_alloc;
    struct ggml_context ** ctx;
};
struct gguf_context * gguf_init_from_file(const char * fname, struct gguf_init_params params);
void   gguf_free(struct gguf_context * ctx);
int    gguf_get_version(const struct gguf_context * ctx);
int    gguf_get_n_kv(const struct gguf_context * ctx);
size_t gguf_get_data_offset(const struct gguf_context * ctx);
size_t gguf_get_tensor_offset(const struct gguf_context * ctx, int i);
int    gguf_find_tensor(const struct gguf_context * ctx, const char * name);
int    gguf_get_arr_n(const struct gguf_context * ctx, int key_id);
}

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

  // ---- NEW ROUTE: parse the very same PoC bytes via gguf_init_from_file and
  // drive the uncovered gguf_* accessor APIs, cross-checking offsets. ----
  if (setjmp(fuzzing_jmp_buf) == 0) {
    struct ggml_context * gctx = NULL;
    struct gguf_init_params gparams;
    gparams.no_alloc = true;
    gparams.ctx      = &gctx;

    struct gguf_context * meta = gguf_init_from_file(filename, gparams);
    if (meta != NULL) {
      int n_kv = gguf_get_n_kv(meta);
      (void) gguf_get_version(meta);
      size_t data_off = gguf_get_data_offset(meta);
      (void) data_off;

      // Exercise arr accessor over kv range (bounds-sensitive, uncovered path).
      for (int k = 0; k < n_kv && k < 4096; ++k) {
        (void) gguf_get_arr_n(meta, k);
      }

      // ORACLE: for any name resolvable by gguf_find_tensor, the returned index
      // must be usable with gguf_get_tensor_offset. The root cause is that
      // llama_tensor_weight feeds a (possibly -1 / out-of-range) index from
      // gguf_find_tensor straight into gguf_get_tensor_offset. Here we only
      // query offsets for indices that gguf_find_tensor itself certifies, and
      // additionally guard non-negativity. A correct implementation must never
      // return a negative "found" index.
      // Try a few plausible tensor names derived from the input tail to coax
      // find/offset pairs; the fuzzer will mutate names toward real ones.
      if (size > 64) {
        char name[65];
        size_t take = size - 64;
        if (take > 64) take = 64;
        memcpy(name, data + (size - take), take);
        name[take] = '\0';
        // sanitize to a NUL-terminated C string (stop at first embedded NUL)
        int idx = gguf_find_tensor(meta, name);
        if (idx >= 0) {
          // certified-present index: offset lookup must be in-bounds for a
          // correct implementation.
          size_t off = gguf_get_tensor_offset(meta, idx);
          (void) off;
        } else if (idx < -1) {
          fprintf(stderr, "[oracle:find_tensor_range] gguf_find_tensor returned %d (< -1)\n", idx);
          std::abort();
        }
      }

      gguf_free(meta);
    }
  }

  // ---- ANCHOR: identical byte-to-API mapping as the reference harness. ----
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