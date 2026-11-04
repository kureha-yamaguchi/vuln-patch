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
  if (size < 8) {
    return 0;
  }

  llama_backend_init();

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_gguf.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // ---- NEW ROUTE: parse the GGUF ourselves via the public ggml API,
    // the same primitive llama_model_loader uses, then walk the tensor
    // index / offset computation that llama_tensor_weight performs.
    struct ggml_context *ctx = NULL;
    struct gguf_init_params params = {
        /*.no_alloc = */ true,
        /*.ctx      = */ &ctx,
    };

    struct gguf_context *gguf = gguf_init_from_file(filename, params);

    if (gguf != NULL) {
      const size_t data_offset = gguf_get_data_offset(gguf);
      const int    n_kv        = gguf_get_n_kv(gguf);
      const int    version     = gguf_get_version(gguf);
      (void) version;

      // Exercise the KV accessors (uncovered functions) defensively.
      for (int k = 0; k < n_kv; k++) {
        enum gguf_type t = gguf_get_kv_type(gguf, k);
        (void) gguf_type_name(t);
        if (t == GGUF_TYPE_ARRAY) {
          (void) gguf_get_arr_type(gguf, k);
          (void) gguf_get_arr_n(gguf, k);
        } else if (t == GGUF_TYPE_UINT32) {
          (void) gguf_get_val_u32(gguf, k);
        }
      }

      // Walk the tensors exactly like llama_model_loader does: for each
      // ggml tensor in the parsed context, look up its index by name and
      // read its offset. This is the same name->index->offset chain that
      // llama_tensor_weight runs, so a bad index reproduces the root cause
      // (gguf_find_tensor returning -1 / out of range, then
      // gguf_get_tensor_offset reading ctx->infos[-1]).
      if (ctx != NULL) {
        for (struct ggml_tensor *cur = ggml_get_first_tensor(ctx);
             cur != NULL;
             cur = ggml_get_next_tensor(ctx, cur)) {

          const char *name = ggml_get_name(cur);

          // The root-cause lookup. gguf_find_tensor can return -1 when the
          // name is not present in the gguf info table (sibling-file /
          // mismatched-context case). The original code feeds that -1
          // straight into gguf_get_tensor_offset -> infos[-1].
          int tensor_idx = gguf_find_tensor(gguf, name);

          // ORACLE: any correct implementation must only index into the
          // tensor info table with a value the table actually contains.
          // gguf_get_tensor_offset performs ctx->infos[i] with no bounds
          // check, so a negative or out-of-range index is an OOB read.
          const int n_tensors_meta = (int) ggml_nelements(cur); // touch nelements
          (void) n_tensors_meta;

          if (tensor_idx < 0) {
            fprintf(stderr,
                    "[oracle:bad_tensor_index] gguf_find_tensor returned %d "
                    "for tensor '%s' present in ggml_context but absent from "
                    "gguf info table (would index infos[%d])\n",
                    tensor_idx, name ? name : "(null)", tensor_idx);
            std::abort();
          }

          // Mirror llama_tensor_weight's own offset computation.
          const size_t off = data_offset +
                             gguf_get_tensor_offset(gguf, tensor_idx);
          const size_t nb  = ggml_nbytes(cur);

          // ORACLE: the offset math must not wrap. llama_tensor_weight
          // guards offs + nbytes < offs; verify the same invariant here so
          // a fix that only touches the loader but not the offset table is
          // still caught.
          if (off + nb < off) {
            fprintf(stderr,
                    "[oracle:offset_overflow] tensor '%s' offset %zu + "
                    "nbytes %zu wraps around\n",
                    name ? name : "(null)", off, nb);
            std::abort();
          }

          (void) ggml_type_name(cur->type);
        }
      }

      gguf_free(gguf);
    }

    // ---- ANCHOR: now drive the identical bytes through the full public
    // model loader, reaching llama_model_loader -> llama_tensor_weight ->
    // gguf_get_tensor_offset the way the recorded PoC does.
    auto model_params = llama_model_params{};
    memset(&model_params, 0x0, sizeof(struct llama_model_params));
    model_params.use_mmap = false;
    model_params.progress_callback = [](float progress, void *ctx) {
      (void)ctx;
      return progress > 0.50;
    };

    struct llama_model *model =
        llama_load_model_from_file(filename, model_params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}