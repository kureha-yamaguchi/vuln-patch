#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Declaration from common/common.cpp.
struct llama_model * llama_load_model_from_hf(
    const char * repo,
    const char * model,
    const char * path_model,
    const char * hf_token,
    const struct llama_model_params & params);

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

static void append_u32(std::string & out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        out.push_back(static_cast<char>(value >> (8 * i)));
    }
}

static void append_u64(std::string & out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<char>(value >> (8 * i)));
    }
}

static void append_gguf_string(std::string & out, const std::string & value) {
    append_u64(out, value.size());
    out.append(value);
}

static std::string make_name_variant(const uint8_t * data, size_t size) {
    // The two bytes control how much of the remaining fuzz input becomes the
    // tensor-name suffix. The fixed prefix makes truncation at ggml's name
    // field observable without changing or sanitizing the selected bytes.
    const size_t requested =
        static_cast<size_t>(data[0]) |
        (static_cast<size_t>(data[1]) << 8);
    const size_t available = size - 2;
    const size_t suffix_size = requested < available ? requested : available;

    std::string name(64, 'n');
    name.append(reinterpret_cast<const char *>(data + 2), suffix_size);

    std::string out("GGUF", 4);
    append_u32(out, 3);  // GGUF v3
    append_u64(out, 1);  // one tensor
    append_u64(out, 1);  // one metadata entry

    append_gguf_string(out, "general.architecture");
    append_u32(out, 8);  // GGUF_TYPE_STRING
    append_gguf_string(out, "llama");

    append_gguf_string(out, name);
    append_u32(out, 1);  // one dimension
    append_u64(out, 1);  // one element
    append_u32(out, 0);  // GGML_TYPE_F32
    append_u64(out, 0);  // tensor-data offset

    while (out.size() % 32 != 0) {
        out.push_back('\0');
    }
    out.append(4, '\0');
    return out;
}

static bool write_file(const char * path, const void * bytes, size_t size) {
    FILE * fp = fopen(path, "wb");
    if (fp == nullptr) {
        return false;
    }
    const bool written = size == 0 || fwrite(bytes, size, 1, fp) == 1;
    return fclose(fp) == 0 && written;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    if (size > (1u << 20)) {
        return 0;
    }

    static const bool backend_initialized = [] {
        llama_backend_init();
        std::atexit([] { llama_backend_free(); });
        return true;
    }();
    (void)backend_initialized;

    char path_model[256];
    char variant_path[256];
    sprintf(path_model, "/tmp/libfuzzer.hf.%d.gguf", getpid());
    sprintf(variant_path, "/tmp/libfuzzer.hf.variant.%d.gguf", getpid());

    auto params = llama_model_params{};
    memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *) {
        return progress > 0.50f;
    };

    // Preserve the reference target's byte-to-file mapping for the recorded
    // PoC. This existing local file is the HF wrapper's cache candidate.
    if (write_file(path_model, data, size)) {
        if (setjmp(fuzzing_jmp_buf) == 0) {
            llama_model * model = llama_load_model_from_hf(
                "ggml-org/models", "fuzz-model.gguf",
                path_model, nullptr, params);
            if (model != nullptr) {
                llama_free_model(model);
            }
        }
        unlink(path_model);
    }

    // On builds that reject the original malformed name, exercise the same
    // HF entry point with a small GGUF container whose name length and suffix
    // are selected directly from the fuzz input.
    if (size >= 3) {
        const std::string variant = make_name_variant(data, size);
        if (write_file(variant_path, variant.data(), variant.size())) {
            if (setjmp(fuzzing_jmp_buf) == 0) {
                llama_model * model = llama_load_model_from_hf(
                    "ggml-org/models", "fuzz-model.gguf",
                    variant_path, nullptr, params);
                if (model != nullptr) {
                    llama_free_model(model);
                }
            }
            unlink(variant_path);
        }
    }

    return 0;
}