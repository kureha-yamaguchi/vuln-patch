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

// Root-cause probe for the heap-buffer-overflow in gguf_get_tensor_offset
// (read of ctx->infos[tensor_idx].offset) reached from
// llama_tensor_weight() during llama_model_loader construction.
//
// The root cause: llama_tensor_weight() takes a tensor name from the ggml
// context iterator and calls gguf_find_tensor(gguf_ctx, name). If that lookup
// returns a bogus/out-of-range index (e.g. -1), gguf_get_tensor_offset indexes
// ctx->infos[] out of bounds. The size of infos[] was allocated by
// gguf_init_from_file based on the (attacker-controlled) tensor count in the
// GGUF header. Any GGUF file whose parsed tensor table disagrees between the
// ggml_context view and the gguf_context view can drive this.
//
// Direct route: llama_load_model_from_file -> llama_model_load ->
// llama_model_loader(ctor) -> weights.emplace_back(..) -> llama_tensor_weight()
// -> gguf_get_tensor_offset(). That is exactly the reference-harness route, so
// we keep its bytes-to-file mapping verbatim (the PoC is a GGUF blob written to
// a temp file). We diverge by exercising the loader under BOTH mmap settings
// and reloading, to open additional code paths through the same ctor region
// while letting the fuzzer mutate the GGUF structure around the anchor.

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

static void try_load(const char *filename, bool use_mmap) {
  auto params = llama_model_params{};
  memset(&params, 0x0, sizeof(struct llama_model_params));
  params.use_mmap = use_mmap;
  // Return false quickly so we don't spend time actually mapping tensors;
  // the crash we probe occurs during loader construction, before progress.
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  if (setjmp(fuzzing_jmp_buf) == 0) {
    llama_model *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  llama_backend_init();

  // Same bytes-to-API mapping as the reference harness: the raw input IS the
  // GGUF file contents. No re-encoding, no length prefix.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  if (size) {
    fwrite(data, size, 1, fp);
  }
  fclose(fp);

  // Divergence from the reference harness: drive the SAME parsed GGUF state
  // through the loader along two different configurations. Both run the full
  // llama_model_loader constructor, which is where llama_tensor_weight() and
  // gguf_get_tensor_offset() live. use_mmap toggles a different file-size /
  // bounds path inside the same region (the file->size check in the ctor uses
  // llama_file size handling that differs between mmap and non-mmap reads).
  try_load(filename, /*use_mmap=*/false);
  try_load(filename, /*use_mmap=*/true);

  llama_backend_free();

  unlink(filename);
  return 0;
}