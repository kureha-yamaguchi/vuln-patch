#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

static bool write_file(const char *path, const uint8_t *data, size_t size) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return false;
  fwrite(data, size, 1, fp);
  fclose(fp);
  return true;
}

// Peek at split.count via the gguf metadata API (no tensor offsets touched).
static int peek_split_count(const char *path) {
  struct gguf_init_params gp = {/*.no_alloc =*/true, /*.ctx =*/NULL};
  struct gguf_context *g = gguf_init_from_file(path, gp);
  if (!g) return 1;
  int n = 1;
  int kid = gguf_find_key(g, "split.count");
  if (kid >= 0 && gguf_get_kv_type(g, kid) == GGUF_TYPE_UINT16) {
    n = (int)gguf_get_val_u16(g, kid);
  }
  gguf_free(g);
  if (n < 1) n = 1;
  if (n > 8) n = 8;
  return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  llama_backend_init();

  char prefix[256];
  snprintf(prefix, sizeof(prefix), "/tmp/libfuzzer.%d", getpid());

  // Probe file to learn the declared split count.
  char probe[300];
  snprintf(probe, sizeof(probe), "%s.probe", prefix);
  if (!write_file(probe, data, size)) {
    llama_backend_free();
    return 0;
  }
  int n_split = peek_split_count(probe);
  unlink(probe);

  // Main file named in split convention so the loader's split route is live.
  std::vector<std::string> written;
  char main_path[512];
  llama_split_path(main_path, sizeof(main_path), prefix, 0, n_split);
  if (!write_file(main_path, data, size)) {
    llama_backend_free();
    return 0;
  }
  written.push_back(main_path);

  // Verify the naming round-trips through llama_split_prefix.
  char got_prefix[512] = {0};
  int plen = llama_split_prefix(got_prefix, sizeof(got_prefix), main_path, 0, n_split);
  if (plen > 0 && strcmp(got_prefix, prefix) != 0) {
    fprintf(stderr, "[oracle:split_prefix] prefix mismatch '%s' vs '%s'\n", got_prefix, prefix);
    std::abort();
  }

  // Additional shards: same bytes, so split-loop tensor weights are built too.
  for (int i = 1; i < n_split; i++) {
    char sp[512];
    llama_split_path(sp, sizeof(sp), prefix, i, n_split);
    if (write_file(sp, data, size)) written.push_back(sp);
  }

  char out_path[300];
  snprintf(out_path, sizeof(out_path), "%s.quant.gguf", prefix);

  // New route: quantize path constructs llama_model_loader (check_tensors=true).
  if (setjmp(fuzzing_jmp_buf) == 0) {
    llama_model_quantize_params qp = llama_model_quantize_default_params();
    qp.nthread = 1;
    qp.ftype = LLAMA_FTYPE_MOSTLY_Q8_0;
    qp.only_copy = (size > 0) ? ((data[size - 1] & 1) != 0) : false;
    (void)llama_model_quantize(main_path, out_path, &qp);
  }
  unlink(out_path);

  // Then the regular load path, through the split-named file.
  auto params = llama_model_default_params();
  params.use_mmap = false;
  params.n_gpu_layers = 0;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(main_path, params);
    if (model != nullptr) {
      int32_t n_meta = llama_model_meta_count(model);
      char buf[256];
      for (int32_t i = 0; i < n_meta && i < 64; i++) {
        llama_model_meta_key_by_index(model, i, buf, sizeof(buf));
        llama_model_meta_val_str_by_index(model, i, buf, sizeof(buf));
      }
      llama_model_desc(model, buf, sizeof(buf));
      (void)llama_model_size(model);
      (void)llama_model_n_params(model);
      llama_free_model(model);
    }
  }
  llama_backend_free();

  for (auto &p : written) unlink(p.c_str());
  return 0;
}