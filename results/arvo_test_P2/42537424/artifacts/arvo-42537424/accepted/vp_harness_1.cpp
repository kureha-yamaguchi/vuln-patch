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

// The original bug: a corrupted GGUF file drives llama_model_loader's
// per-tensor loop, which constructs a llama_tensor_weight for every tensor
// in the gguf context. That constructor calls gguf_find_tensor(name) and
// then gguf_get_tensor_offset(ctx, tensor_idx). The crash was a heap OOB
// READ inside gguf_get_tensor_offset: ctx->infos[i].offset where i was a
// bad index. The RPC fix never touched gguf_get_tensor_offset or
// llama_tensor_weight, so whatever indexing weakness exists there still
// exists.  We drive the exact same public route as the reference harness
// (llama_load_model_from_file), which is the direct path into that region,
// but additionally re-enter the loader a second time to exercise repeated /
// re-entrant parsing of the same corrupted metadata.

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

  // Params: same mapping as the reference harness so the recorded PoC stays
  // a valid seed (raw bytes -> file -> llama_load_model_from_file).
  auto params = llama_model_params{};
  memset(&params, 0x0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // Primary route: drive the fuzzed bytes straight into the loader, which
    // walks every tensor and constructs llama_tensor_weight, reaching
    // gguf_get_tensor_offset with whatever tensor index the corrupted file
    // induces.
    llama_model *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);

      // EXPLORE: a well-formed file loaded once; load it a second time with
      // mmap enabled to drive the same metadata parsing through a different
      // internal path (mmap vs read), re-entering the same tensor-indexing
      // region a second time on the identical parsed state.
      auto params2 = llama_model_params{};
      memset(&params2, 0x0, sizeof(struct llama_model_params));
      params2.use_mmap = true;
      params2.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50;
      };
      llama_model *model2 = llama_load_model_from_file(filename, params2);
      if (model2 != nullptr) {
        llama_free_model(model2);
      }
    } else {
      // EXPLORE: the first attempt rejected the file. Retry via the
      // vocab-only path, which still runs the full metadata + tensor-index
      // construction in llama_model_loader (where the crash frame lives) but
      // skips tensor data loading, reaching the same under-fuzzed region
      // along a different downstream branch.
      auto params3 = llama_model_params{};
      memset(&params3, 0x0, sizeof(struct llama_model_params));
      params3.use_mmap = false;
      params3.vocab_only = true;
      params3.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50;
      };
      llama_model *model3 = llama_load_model_from_file(filename, params3);
      if (model3 != nullptr) {
        llama_free_model(model3);
      }
    }
  }

  llama_backend_free();

  unlink(filename);
  return 0;
}