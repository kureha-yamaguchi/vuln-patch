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
  if (size < 8) {
    return 0;
  }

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
    // NEW ROUTE: parse the same GGUF bytes directly through the low-level
    // gguf_* public API (bypassing llama_model_loader) and exercise the
    // tensor-offset / key-value accessors that no accepted harness reaches.
    struct ggml_context * ctx = NULL;
    struct gguf_init_params params = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &ctx,
    };

    struct gguf_context * meta = gguf_init_from_file(filename, params);
    if (meta != NULL) {
      const int n_kv      = gguf_get_n_kv(meta);
      const int version   = gguf_get_version(meta);
      (void) version;

      // Walk key-value metadata through the accessor family (uncovered).
      for (int k = 0; k < n_kv; ++k) {
        enum gguf_type t = gguf_get_kv_type(meta, k);
        const char * tn = gguf_type_name(t);
        (void) tn;
        if (t == GGUF_TYPE_UINT32) {
          volatile uint32_t v = gguf_get_val_u32(meta, k);
          (void) v;
        } else if (t == GGUF_TYPE_ARRAY) {
          enum gguf_type at = gguf_get_arr_type(meta, k);
          const char * atn = gguf_type_name(at);
          (void) atn;
          volatile int an = gguf_get_arr_n(meta, k);
          (void) an;
        }
      }

      const size_t data_offset = gguf_get_data_offset(meta);
      (void) data_offset;

      // Walk tensors via the context iterators and resolve each by name.
      // This is the same lookup llama_tensor_weight performs, but done
      // directly so we can probe the index that gguf_find_tensor returns.
      if (ctx != NULL) {
        int walked = 0;
        for (struct ggml_tensor * cur = ggml_get_first_tensor(ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(ctx, cur)) {
          const char * nm = ggml_get_name(cur);

          // ROOT CAUSE probe: gguf_find_tensor must return a valid in-range
          // index for a name the context genuinely contains. If it does not,
          // gguf_get_tensor_offset(meta, idx) reads ctx->infos[idx] OOB.
          const int idx = gguf_find_tensor(meta, nm);

          // ORACLE: a name obtained from the live context should resolve to a
          // non-negative index; any correct implementation guarantees this.
          if (idx < 0) {
            fprintf(stderr,
                    "[oracle:find_tensor_name_missing] tensor '%s' present in "
                    "ggml_context but gguf_find_tensor returned %d\n",
                    nm ? nm : "(null)", idx);
            std::abort();
          }

          // Drive the exact crash-site accessor. On the vulnerable build an
          // invalid/negative idx here reproduces the heap-buffer-overflow in
          // gguf_get_tensor_offset along a route the loader did not take.
          volatile size_t offs = gguf_get_tensor_offset(meta, idx);
          (void) offs;

          // Also exercise tensor metadata accessors (uncovered).
          volatile int64_t ne = ggml_nelements(cur);
          (void) ne;
          volatile size_t nb = ggml_nbytes(cur);
          (void) nb;
          const char * tyn = ggml_type_name(cur->type);
          (void) tyn;

          if (++walked > 4096) break;
        }
      }

      gguf_free(meta);
    }

    // ANCHOR: drive the same bytes through the full public loader path, which
    // is where the originally recorded PoC triggers the known crash. On the
    // fixed build the direct probe above runs first, then this proceeds.
    auto model_params = llama_model_params{};
    memset(&model_params, 0x0, sizeof(struct llama_model_params));
    model_params.use_mmap = false;
    model_params.progress_callback = [](float progress, void *c) {
      (void)c;
      return progress > 0.50;
    };

    auto *model = llama_load_model_from_file(filename, model_params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}