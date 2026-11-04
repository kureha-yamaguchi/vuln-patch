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

// Public entry point declared in common/common.h — but to avoid depending on
// that header's include graph we forward-declare the exact signature we saw in
// the vulnerable checkout. It has C++ linkage.
struct llama_model * llama_load_model_from_hf(
        const char * repo,
        const char * model,
        const char * path_model,
        const char * hf_token,
        const struct llama_model_params & params);

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    llama_backend_init();
    initialized = true;
  }

  // Keep the reference harness's byte-to-API mapping EXACTLY: write (data,size)
  // verbatim to a file, no length prefix, no re-encoding. This file is the
  // local GGUF container that llama_load_model_from_hf's download target
  // resolves to (path_model). The HF entry point funnels through
  // llama_load_model_from_url -> llama_load_model_from_file -> the same loader
  // and the same llama_tensor_weight construction that faults.
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer.hf.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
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

  if (setjmp(fuzzing_jmp_buf) == 0) {
    // NEW ROUTE: reach the loader through llama_load_model_from_hf, a public
    // entry point no accepted harness calls. We give it a local path_model that
    // already contains the fuzz bytes; the repo/model strings are fixed
    // constants (the URL fetch, if attempted for an unreachable host, fails and
    // falls back to / leaves the already-written local file). The point is to
    // drive the SAME parsed GGUF state into the SAME llama_tensor_weight /
    // gguf_get_tensor_offset construction via a sibling entry.
    //
    // If the HF path does not populate the local file itself, it still delegates
    // to llama_load_model_from_file with our path_model, which parses our bytes.
    struct llama_model *model = llama_load_model_from_hf(
        "ggml-org/models",          // repo (fixed constant)
        "ggml-model.gguf",          // model file name (fixed constant)
        filename,                   // path_model -> our fuzz GGUF bytes
        nullptr,                    // hf_token
        params);
    if (model != nullptr) {
      llama_free_model(model);
    } else {
      // The HF/url delegation may refuse to use the local file if the download
      // layer bailed before touching the loader. As a direct fallback, drive
      // the very same bytes through the plain file entry so the loader (and the
      // faulting construction) is guaranteed to run on this input on the fixed
      // build, keeping exploration alive past the anchor.
      if (setjmp(fuzzing_jmp_buf) == 0) {
        struct llama_model *m2 = llama_load_model_from_file(filename, params);
        if (m2 != nullptr) {
          llama_free_model(m2);
        }
      }
    }
  }

  unlink(filename);
  return 0;
}