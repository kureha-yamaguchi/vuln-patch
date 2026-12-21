#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
  longjmp(fuzzing_jmp_buf, 1);
}

static void put_u32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) {
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }
}

static void put_u64(std::vector<uint8_t> &out, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }
}

static void put_string(std::vector<uint8_t> &out, const char *text) {
  const size_t length = std::strlen(text);
  put_u64(out, length);
  out.insert(out.end(), text, text + length);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct Backend {
    Backend() { llama_backend_init(); }
    ~Backend() { llama_backend_free(); }
  };
  static Backend backend;
  (void)backend;

  if (size < 3 || size > 131072) {
    return 0;
  }

  // Keep the recorded input's file mapping identical to the reference target.
  char filename[256];
  std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  std::fwrite(data, size, 1, fp);
  std::fclose(fp);

  // Construct a separate, unsplit GGUF v2. The first two fuzz bytes select
  // the tensor-name length; the remaining bytes supply its contents. Replace
  // embedded NULs so C-string name lookup tests truncation at ggml's name
  // field rather than truncation at an input NUL.
  const size_t selected =
      static_cast<size_t>(data[0]) | (static_cast<size_t>(data[1]) << 8);
  const size_t name_length = selected % (size - 1);

  std::vector<uint8_t> v2;
  v2.reserve(size + 256);
  v2.push_back('G');
  v2.push_back('G');
  v2.push_back('U');
  v2.push_back('F');
  put_u32(v2, 2);  // GGUF version
  put_u64(v2, 1);  // one tensor
  put_u64(v2, 1);  // one metadata entry

  put_string(v2, "general.architecture");
  put_u32(v2, 8);  // GGUF_TYPE_STRING
  put_string(v2, "llama");

  put_u64(v2, name_length);
  for (size_t i = 0; i < name_length; ++i) {
    const uint8_t byte = data[2 + i];
    v2.push_back(byte == 0 ? static_cast<uint8_t>('_') : byte);
  }
  put_u32(v2, 1);  // one dimension
  put_u64(v2, 1);  // one element
  put_u32(v2, 0);  // GGML_TYPE_F32
  put_u64(v2, 0);  // offset within the tensor-data section
  while (v2.size() % 32 != 0) {
    v2.push_back(0);
  }
  put_u32(v2, 0);  // four bytes of tensor data

  char v2_filename[256];
  std::sprintf(v2_filename, "/tmp/libfuzzer.%d.v2", getpid());
  fp = std::fopen(v2_filename, "wb");
  if (fp) {
    const bool written = std::fwrite(v2.data(), v2.size(), 1, fp) == 1;
    std::fclose(fp);

    // Exercise the v2 import before the seeded PoC can crash in its v3 path.
    if (written && setjmp(fuzzing_jmp_buf) == 0) {
      auto params = llama_model_default_params();
      params.use_mmap = false;
      params.check_tensors = true;
      params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50;
      };
      auto *model = llama_load_model_from_file(v2_filename, params);
      if (model != nullptr) {
        llama_free_model(model);
      }
    }
  }
  unlink(v2_filename);

  // Preserve the reference harness's call and parameters for the PoC anchor.
  auto params = llama_model_params{};
  std::memset(&params, 0, sizeof(params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }

  unlink(filename);
  return 0;
}