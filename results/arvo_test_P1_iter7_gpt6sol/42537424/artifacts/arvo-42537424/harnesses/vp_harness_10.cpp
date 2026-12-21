#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "common.h"
#include "gguf.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <tuple>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

static void put_le(FILE *fp, uint64_t value, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) {
        fputc(static_cast<unsigned char>(value >> (8 * i)), fp);
    }
}

static bool write_name_variant(const char *path, const uint8_t *data,
                               size_t size) {
    if (size < 2) {
        return false;
    }

    const size_t requested = size_t(data[0]) | (size_t(data[1]) << 8);
    const size_t name_len = std::min(requested, size - 2);

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }

    // GGUF v3 with one F32 tensor. The fuzz input controls both the tensor
    // name length and its bytes; the original input is written separately.
    fwrite("GGUF", 1, 4, fp);
    put_le(fp, 3, 4);             // version
    put_le(fp, 1, 8);             // tensor count
    put_le(fp, 0, 8);             // metadata count
    put_le(fp, name_len, 8);
    fwrite(data + 2, 1, name_len, fp);
    put_le(fp, 1, 4);             // dimensions
    put_le(fp, 1, 8);             // elements in dimension 0
    put_le(fp, 0, 4);             // GGML_TYPE_F32
    put_le(fp, 0, 8);             // tensor data offset

    long position = ftell(fp);
    if (position < 0) {
        fclose(fp);
        return false;
    }
    while (position++ % 32 != 0) {
        fputc(0, fp);
    }
    put_le(fp, 0, 4);             // one F32 tensor element
    return fclose(fp) == 0;
}

static void inspect_imported_names(const char *path) {
    ggml_context *tensor_ctx = nullptr;
    gguf_init_params params = {true, &tensor_ctx};
    gguf_context *gguf = gguf_init_from_file(path, params);

    if (gguf) {
        // Exercise the name round-trip on the *raw* input before model
        // initialization. A missing name is an input condition, not an
        // assertion: the model loader must handle it.
        volatile int missing = 0;
        for (ggml_tensor *tensor = ggml_get_first_tensor(tensor_ctx);
             tensor;
             tensor = ggml_get_next_tensor(tensor_ctx, tensor)) {
            if (gguf_find_tensor(gguf, ggml_get_name(tensor)) < 0) {
                ++missing;
            }
        }
        (void)missing;
        gguf_free(gguf);
    }
    if (tensor_ctx) {
        ggml_free(tensor_ctx);
    }
}

static void initialize_model(const char *path) {
    gpt_params params;
    params.model = path;
    params.use_mmap = false;

    auto result = llama_init_from_gpt_params(params);
    if (std::get<1>(result)) {
        llama_free(std::get<1>(result));
    }
    if (std::get<0>(result)) {
        llama_free_model(std::get<0>(result));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 24 || size > (1u << 20)) {
        return 0;
    }

    static const bool backend_ready = [] {
        llama_backend_init();
        return true;
    }();
    (void)backend_ready;

    char path[256];
    char variant_path[256];
    snprintf(path, sizeof(path), "/tmp/libfuzzer.%d", getpid());
    snprintf(variant_path, sizeof(variant_path),
             "/tmp/libfuzzer.name-variant.%d", getpid());

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return 0;
    }
    const bool written = fwrite(data, 1, size, fp) == size;
    const bool closed = fclose(fp) == 0;
    if (!written || !closed) {
        unlink(path);
        return 0;
    }

    if (setjmp(fuzzing_jmp_buf) == 0) {
        inspect_imported_names(path);
        initialize_model(path);  // Exact recorded bytes, via the H3 entry point.

        // On builds that handle the raw input, also probe the same entry
        // point with a valid container whose name is carved from those bytes.
        if (write_name_variant(variant_path, data, size)) {
            initialize_model(variant_path);
        }
    }

    unlink(variant_path);
    unlink(path);
    return 0;
}