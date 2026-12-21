#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "gguf.h"
#include <cstdint>
#include <cstdio>
#include <cstring>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
  longjmp(fuzzing_jmp_buf, 1);
}

struct BackendLifetime {
  BackendLifetime() { llama_backend_init(); }
  ~BackendLifetime() { llama_backend_free(); }
};

static void write_u32(FILE *fp, uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    fputc(static_cast<unsigned char>(value >> (8 * i)), fp);
  }
}

static void write_u64(FILE *fp, uint64_t value) {
  for (int i = 0; i < 8; ++i) {
    fputc(static_cast<unsigned char>(value >> (8 * i)), fp);
  }
}

static void write_string(FILE *fp, const char *value) {
  const size_t length = strlen(value);
  write_u64(fp, length);
  fwrite(value, 1, length, fp);
}

static void write_v2(FILE *fp, const uint8_t *data, size_t size) {
  // The seed's first byte is 0x47, giving a 71-byte tensor name. Mutations
  // can select the entire 0..255 length range, including short names.
  const unsigned name_length = size ? data[0] : 0;

  fwrite("GGUF", 1, 4, fp);
  write_u32(fp, 2);
  write_u64(fp, 1);  // tensor count
  write_u64(fp, 1);  // key-value count

  write_string(fp, "general.architecture");
  write_u32(fp, 8);  // GGUF_TYPE_STRING
  write_string(fp, "llama");

  write_u64(fp, name_length);
  for (unsigned i = 0; i < name_length; ++i) {
    uint8_t byte = 'n';
    if (size > 32) {
      byte = data[32 + i % (size - 32)];
    } else if (size) {
      byte = data[i % size];
    }
    // Keep the fuzz-controlled bytes usable as one C-string name, so an
    // overlong name tests truncation rather than an earlier embedded NUL.
    fputc(byte ? byte : 'n', fp);
  }
  write_u32(fp, 1);  // dimensions
  write_u64(fp, 1);  // elements in dimension 0
  write_u32(fp, 0);  // GGML_TYPE_F32
  write_u64(fp, 0);  // tensor offset within the data section

  const long position = ftell(fp);
  if (position >= 0) {
    for (long padding = (32 - position % 32) % 32; padding; --padding) {
      fputc(0, fp);
    }
  }
  write_u32(fp, 0);  // one F32 tensor value
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static BackendLifetime backend;

  char filename[256];
  char v2_filename[256];
  sprintf(filename, "/tmp/libfuzzer.%d", getpid());
  sprintf(v2_filename, "/tmp/libfuzzer-v2.%d", getpid());

  // Preserve the reference target's exact bytes-to-file mapping for the PoC.
  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  fp = fopen(v2_filename, "wb");
  if (!fp) {
    unlink(filename);
    return 0;
  }
  write_v2(fp, data, size);
  fclose(fp);

  auto params = llama_model_params{};
  memset(&params, 0, sizeof(struct llama_model_params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  // Exercise the v2 tensor-import route before the anchored PoC load.
  // Confirm through the public GGUF and ggml APIs that the generated file
  // actually imported the intended architecture and one-element tensor.
  bool valid_v2 = false;
  if (setjmp(fuzzing_jmp_buf) == 0) {
    struct ggml_context *tensor_context = nullptr;
    struct gguf_init_params init = {true, &tensor_context};
    struct gguf_context *gguf = gguf_init_from_file(v2_filename, init);
    if (gguf) {
      const char *architecture = gguf_get_val_str(gguf, 0);
      struct ggml_tensor *tensor =
          tensor_context ? ggml_get_first_tensor(tensor_context) : nullptr;
      valid_v2 = architecture && strcmp(architecture, "llama") == 0 &&
                 tensor && ggml_nelements(tensor) == 1;
      gguf_free(gguf);
    }
    if (tensor_context) {
      ggml_free(tensor_context);
    }
  }

  if (valid_v2 && setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(v2_filename, params);
    if (model) {
      llama_free_model(model);
    }
  }

  if (setjmp(fuzzing_jmp_buf) == 0) {
    auto *model = llama_load_model_from_file(filename, params);
    if (model) {
      llama_free_model(model);
    }
  }

  unlink(v2_filename);
  unlink(filename);
  return 0;
}