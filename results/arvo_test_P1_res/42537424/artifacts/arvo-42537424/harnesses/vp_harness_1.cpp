/* Copyright 2024 Google LLC
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
      http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Root cause: llama_model_loader's constructor builds a vector of
// llama_tensor_weight, one per tensor returned by ggml_get_first/next_tensor
// over the ctx produced by gguf_init_from_file. For each tensor it calls
// llama_tensor_weight(... cur->name ...), which does:
//     gguf_find_tensor(gguf_ctx, name)  -> tensor_idx
//     gguf_get_tensor_offset(gguf_ctx, tensor_idx)
// gguf_get_tensor_offset blindly indexes ctx->infos[i] with no bounds check.
// If gguf_find_tensor returns a negative / out-of-range index (e.g. the
// tensor name parsed into the ggml ctx does not correspond to a matching
// entry in the gguf infos array, or the infos array was sized differently),
// the read ctx->infos[i].offset overflows the calloc'd infos buffer.
//
// This harness drives the SAME route the reference target uses
// (llama_load_model_from_file -> llama_model_load -> llama_model_loader),
// which is the only public entry point reaching gguf_get_tensor_offset. We
// keep the exact bytes-to-file mapping of the reference harness so the recorded
// GGUF PoC stays valid, but we diverge by exercising additional model-param
// configurations so the fuzzer's mutations drive the tensor-weight construction
// loop along more of its sub-paths (check_tensors, vocab_only, mmap variants).

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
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
  // Same bytes-to-API mapping as the reference harness: the raw input is the
  // GGUF file contents, written verbatim. No re-encoding, no length prefix.
  fwrite(data, size, 1, fp);
  fclose(fp);

  // Derive a few loader-config variations from the leading byte. These do not
  // alter the GGUF payload (so the seed PoC still parses identically) but do
  // steer the loader through different sub-paths of the tensor-weight
  // construction region: with/without check_tensors, with/without mmap, and
  // vocab-only toggling. The tensor-weight loop that reaches
  // gguf_get_tensor_offset runs in llama_model_loader's constructor regardless.
  const uint8_t sel = data[0];

  struct llama_model_params params;
  memset(&params, 0x0, sizeof(struct llama_model_params));

  params.use_mmap      = (sel & 0x01) != 0;
  params.check_tensors = (sel & 0x02) != 0;
  params.vocab_only    = (sel & 0x04) != 0;
  params.n_gpu_layers  = 0;
  params.kv_overrides  = nullptr;
  params.rpc_servers   = nullptr;

  // Keep the reference harness's early-exit progress callback so loads stop
  // after metadata/tensor-index construction (the region of interest) rather
  // than proceeding into full tensor data loading.
  params.progress_callback = [](float progress, void * /*ctx*/) {
    return progress > 0.50f;
  };
  params.progress_callback_user_data = nullptr;

  if (setjmp(fuzzing_jmp_buf) == 0) {
    llama_model *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  llama_backend_free();

  unlink(filename);
  return 0;
}