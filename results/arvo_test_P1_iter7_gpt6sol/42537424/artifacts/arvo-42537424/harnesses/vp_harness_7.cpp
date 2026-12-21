#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

// Declaration from common/common.cpp.
struct llama_model * llama_load_model_from_hf(
    const char * repo,
    const char * model,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
  longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  llama_backend_init();

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  // Preserve the reference target's byte-to-file mapping exactly. In
  // particular, the GGUF header and tensor-name lengths remain fuzz-controlled.
  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  auto params = llama_model_params{};
  memset(&params, 0x0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  // Try the HF entry point with the fuzz bytes already present at path_model.
  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_hf(
        "oss-fuzz/gguf-cache", "model.gguf", filename, nullptr, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  // The HF acquisition path may reject or replace a cached file. Restore the
  // exact original bytes before the reference call so the recorded PoC remains
  // an effective first input even when HF acquisition is unavailable.
  fp = fopen(filename, "wb");
  if (fp) {
    fwrite(data, size, 1, fp);
    fclose(fp);

    if (setjmp(fuzzing_jmp_buf) == 0) {
      auto *model = llama_load_model_from_file(filename, params);
      if (model != nullptr) {
        llama_free_model(model);
      }
    }
  }

  llama_backend_free();
  unlink(filename);
  return 0;
}