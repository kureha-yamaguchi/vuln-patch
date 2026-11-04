#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

// Pick a quantization target from the input without altering the bytes that
// are written to the model file (so the recorded PoC stays a valid seed).
static enum llama_ftype pick_ftype(const uint8_t *data, size_t size) {
  static const enum llama_ftype kTypes[] = {
      LLAMA_FTYPE_MOSTLY_Q8_0,
      LLAMA_FTYPE_MOSTLY_F16,
      LLAMA_FTYPE_ALL_F32,
      LLAMA_FTYPE_MOSTLY_Q4_0,
  };
  uint32_t h = (uint32_t)size;
  for (size_t i = 0; i < size && i < 64; i++) {
    h = h * 31u + data[i];
  }
  return kTypes[h % (sizeof(kTypes) / sizeof(kTypes[0]))];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  llama_backend_init();

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());
  char outname[256];
  sprintf(outname, "/tmp/libfuzzer.%d.quant.gguf", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  // Route 1 (new): the quantizer builds its own llama_model_loader over the
  // same file, walking every tensor through llama_tensor_weight and
  // gguf_get_tensor_offset from a different entry point than model loading.
  if (setjmp(fuzzing_jmp_buf) == 0) {
    llama_model_quantize_params qparams = llama_model_quantize_default_params();
    qparams.nthread = 1;
    qparams.ftype = pick_ftype(data, size);
    qparams.allow_requantize = true;
    qparams.only_copy = (size & 1) != 0;
    qparams.keep_split = false;
    qparams.imatrix = nullptr;
    qparams.kv_overrides = nullptr;
    (void)llama_model_quantize(filename, outname, &qparams);
  }
  unlink(outname);

  // Route 2: vocab-only load (metadata/vocab paths, skips tensor creation).
  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto params = llama_model_default_params();
    params.use_mmap = false;
    params.vocab_only = true;
    params.n_gpu_layers = 0;
    params.rpc_servers = nullptr;
    params.kv_overrides = nullptr;
    params.progress_callback = [](float progress, void *ctx) {
      (void)ctx;
      return progress > 0.50;
    };
    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  // Route 3: the anchored full load, same as the reference harness.
  if (setjmp(fuzzing_jmp_buf) == 0) {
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