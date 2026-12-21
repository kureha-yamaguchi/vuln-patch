#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
  longjmp(fuzzing_jmp_buf, 1);
}

static void append_u32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i) {
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }
}

static void append_u64(std::vector<uint8_t> &out, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
  }
}

static void append_string(std::vector<uint8_t> &out, const char *value) {
  const size_t length = strlen(value);
  append_u64(out, length);
  out.insert(out.end(), value, value + length);
}

struct Backend {
  Backend() { llama_backend_init(); }
  ~Backend() { llama_backend_free(); }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static Backend backend;

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  auto params = llama_model_params{};
  memset(&params, 0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  // Preserve the reference target's verbatim bytes-to-file-to-API route.
  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }
  unlink(filename);

  if (size <= 32) {
    return 0;
  }

  // Separately build an unsplit GGUF v2. The full value of data[4] controls
  // how far its tensor name extends beyond ggml's fixed-size name field.
  const size_t name_length = 64 + static_cast<size_t>(data[4]);
  const size_t name_source_length = size - 32;
  std::vector<uint8_t> gguf;
  gguf.reserve(256 + name_length);

  gguf.push_back('G');
  gguf.push_back('G');
  gguf.push_back('U');
  gguf.push_back('F');
  append_u32(gguf, 2);  // GGUF version
  append_u64(gguf, 1);  // tensor count
  append_u64(gguf, 1);  // metadata count

  append_string(gguf, "general.architecture");
  append_u32(gguf, 8);  // GGUF_TYPE_STRING
  append_string(gguf, "llama");

  append_u64(gguf, name_length);
  for (size_t i = 0; i < name_length; ++i) {
    uint8_t byte = data[32 + i % name_source_length];
    // Keep the fuzz-controlled name usable as a C string after import.
    gguf.push_back(byte == 0 ? 'x' : byte);
  }
  append_u32(gguf, 1);  // one dimension
  append_u64(gguf, 1);  // one element
  append_u32(gguf, 0);  // GGML_TYPE_F32
  append_u64(gguf, 0);  // tensor offset within the data section

  while (gguf.size() % 32 != 0) {
    gguf.push_back(0);
  }
  append_u32(gguf, 0);  // one F32 tensor element

  char v2_filename[256];
  snprintf(v2_filename, sizeof(v2_filename), "/tmp/libfuzzer.%d.v2",
           getpid());
  fp = fopen(v2_filename, "wb");
  if (!fp) {
    return 0;
  }
  const bool written = fwrite(gguf.data(), gguf.size(), 1, fp) == 1;
  fclose(fp);

  if (written && setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(v2_filename, params);
    if (model != nullptr) {
      llama_free_model(model);
    }
  }
  unlink(v2_filename);
  return 0;
}