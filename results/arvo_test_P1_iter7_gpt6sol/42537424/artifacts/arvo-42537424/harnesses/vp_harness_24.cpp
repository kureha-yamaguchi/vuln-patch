#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
  longjmp(fuzzing_jmp_buf, 1);
}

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

static bool write_v2(const char *path, const uint8_t *data, size_t size) {
  FILE *fp = fopen(path, "wb");
  if (!fp) {
    return false;
  }

  // A separate, unsplit GGUF v2 container. The first fuzz byte controls the
  // complete range of tensor-name lengths from 1 through 256.
  const size_t name_length = 1 + data[0];

  fwrite("GGUF", 1, 4, fp);
  write_u32(fp, 2);
  write_u64(fp, 1);  // tensor count
  write_u64(fp, 1);  // key-value count

  write_string(fp, "general.architecture");
  write_u32(fp, 8);  // GGUF_TYPE_STRING
  write_string(fp, "llama");

  write_u64(fp, name_length);
  for (size_t i = 0; i < name_length; ++i) {
    const uint8_t byte = data[(32 + i) % size];
    fputc(byte == 0 ? 'a' : byte, fp);
  }
  write_u32(fp, 1);  // dimensions
  write_u64(fp, 1);  // one element
  write_u32(fp, 0);  // GGML_TYPE_F32
  write_u64(fp, 0);  // offset within the tensor-data section

  const long position = ftell(fp);
  if (position < 0) {
    fclose(fp);
    return false;
  }
  for (long padding = (32 - position % 32) % 32; padding > 0; --padding) {
    fputc(0, fp);
  }
  write_u32(fp, 0);  // tensor data

  const bool written = !ferror(fp);
  fclose(fp);
  return written;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 1024 * 1024) {
    return 0;
  }

  llama_backend_init();

  char filename[256];
  char v2_filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
  snprintf(v2_filename, sizeof(v2_filename), "/tmp/libfuzzer.%d.v2",
           getpid());

  // Preserve the reference target's byte-for-byte PoC-to-file mapping.
  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    llama_backend_free();
    return 0;
  }
  fwrite(data, size, 1, fp);
  fclose(fp);

  auto params = llama_model_params{};
  memset(&params, 0, sizeof(params));
  params.use_mmap = false;
  params.progress_callback = [](float progress, void *ctx) {
    (void)ctx;
    return progress > 0.50;
  };

  // Exercise the constructed v2 name through the loader before the recorded
  // PoC can terminate execution at its already-known v3 crash.
  if (write_v2(v2_filename, data, size)) {
    if (setjmp(fuzzing_jmp_buf) == 0) {
      gguf_init_params inspect_params = {};
      inspect_params.no_alloc = true;
      inspect_params.ctx = nullptr;
      gguf_context *meta = gguf_init_from_file(v2_filename, inspect_params);
      if (meta) {
        const char *architecture = gguf_get_val_str(meta, 0);
        const bool valid_architecture =
            architecture && strcmp(architecture, "llama") == 0;
        gguf_free(meta);

        if (valid_architecture) {
          auto v2_params = params;
          v2_params.check_tensors = true;
          llama_model *model =
              llama_load_model_from_file(v2_filename, v2_params);
          if (model) {
            llama_free_model(model);
          }
        }
      }
    }
  }

  if (setjmp(fuzzing_jmp_buf) == 0) {
    llama_model *model = llama_load_model_from_file(filename, params);
    if (model) {
      llama_free_model(model);
    }
  }

  unlink(v2_filename);
  unlink(filename);
  llama_backend_free();
  return 0;
}