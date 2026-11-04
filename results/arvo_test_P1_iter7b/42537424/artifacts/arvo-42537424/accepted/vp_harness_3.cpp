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

// H3: drive the PoC bytes into the llama_model_loader main-file weights loop,
// but through a DIFFERENT public entry point than fuzz_load_model.cpp uses:
// llama_model_quantize(). Quantization constructs a llama_model_loader over
// the input GGUF (same ctor, same `weights.emplace_back(... cur->name, meta, cur)`
// loop, same llama_tensor_weight -> gguf_get_tensor_offset path) before it ever
// touches quantization logic. This opens a new route into the crash region.
//
// On the fixed build (where the -1 index crash is gone), the quantize path runs
// further and the fuzzer explores a region no existing harness drives.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    llama_backend_init();
    initialized = true;
  }

  if (size == 0) {
    return 0;
  }

  // The PoC is a GGUF v3 container. Keep the bytes-to-API mapping identical to
  // the reference harness: write (data, size) verbatim to a temp file, no
  // re-encoding, no length prefix. The fuzzer owns tensor-info name length and
  // offset fields inside those bytes, which is what controls the root cause.
  char in_filename[256];
  char out_filename[256];
  sprintf(in_filename, "/tmp/libfuzzer.in.%d", getpid());
  sprintf(out_filename, "/tmp/libfuzzer.out.%d", getpid());

  FILE *fp = fopen(in_filename, "wb");
  if (!fp) {
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  // Default quantize params (public API, declared in llama.h).
  llama_model_quantize_params qparams = llama_model_quantize_default_params();

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // This constructs a llama_model_loader over the input file, which executes
    // the main-file weights.emplace_back loop -> llama_tensor_weight ctor ->
    // gguf_get_tensor_offset. Same root-cause site, new public route.
    llama_model_quantize(in_filename, out_filename, &qparams);
  }

  unlink(in_filename);
  unlink(out_filename);
  return 0;
}