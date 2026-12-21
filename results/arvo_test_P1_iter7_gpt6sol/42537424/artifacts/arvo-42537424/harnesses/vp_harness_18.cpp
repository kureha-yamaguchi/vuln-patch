#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

// These declarations match the GGUF API used by the model loader.
struct gguf_context;
struct ggml_context;
struct gguf_init_params {
    bool no_alloc;
    ggml_context ** ctx;
};

extern "C" gguf_context * gguf_init_from_file(const char *, gguf_init_params);
extern "C" int gguf_get_n_kv(const gguf_context *);
extern "C" uint32_t gguf_get_val_u32(const gguf_context *, int);
extern "C" void gguf_free(gguf_context *);

llama_model * llama_load_model_from_hf(
    const char * repo, const char * model, const char * path_model,
    const char * hf_token, const llama_model_params & params);

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

static void write_u32(FILE * fp, uint32_t value) {
    uint8_t bytes[4];
    for (unsigned i = 0; i < 4; ++i) {
        bytes[i] = static_cast<uint8_t>(value >> (8 * i));
    }
    fwrite(bytes, 1, sizeof(bytes), fp);
}

static void write_u64(FILE * fp, uint64_t value) {
    write_u32(fp, static_cast<uint32_t>(value));
    write_u32(fp, static_cast<uint32_t>(value >> 32));
}

static bool write_variant(
    const char * path, const uint8_t * data, size_t size, uint32_t mode) {
    FILE * fp = fopen(path, "wb");
    if (!fp) {
        return false;
    }

    // A GGUF v3 cache entry with one fuzz-controlled tensor name. Unlike the
    // verbatim cache entry below, its header remains valid as the seed mutates.
    fwrite("GGUF", 1, 4, fp);
    write_u32(fp, 3);
    write_u64(fp, 1); // tensor count
    write_u64(fp, 1); // metadata count

    static const char key[] = "harness.mode";
    write_u64(fp, sizeof(key) - 1);
    fwrite(key, 1, sizeof(key) - 1, fp);
    write_u32(fp, 4); // GGUF_TYPE_UINT32
    write_u32(fp, mode);

    write_u64(fp, size);
    fwrite(data, 1, size, fp); // retain the full range of name bytes and lengths
    write_u32(fp, 1);          // dimensions
    write_u64(fp, 1);          // extent
    write_u32(fp, 0);          // GGML_TYPE_F32
    write_u64(fp, 0);          // tensor data offset

    static const uint8_t zeros[32] = {};
    const long position = ftell(fp);
    if (position < 0) {
        fclose(fp);
        return false;
    }
    const size_t padding = (32 - (static_cast<size_t>(position) & 31)) & 31;
    fwrite(zeros, 1, padding, fp);
    fwrite(zeros, 1, sizeof(zeros), fp);
    return fclose(fp) == 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    struct Backend {
        Backend() { llama_backend_init(); }
        ~Backend() { llama_backend_free(); }
    };
    static Backend backend;

    if (size < 4 || size > (1u << 20)) {
        return 0;
    }

    char raw_path[256];
    char variant_path[256];
    snprintf(raw_path, sizeof(raw_path), "/tmp/libfuzzer.%d.hf-raw.gguf", getpid());
    snprintf(variant_path, sizeof(variant_path),
             "/tmp/libfuzzer.%d.hf-variant.gguf", getpid());

    FILE * fp = fopen(raw_path, "wb");
    if (!fp) {
        return 0;
    }
    // Preserve the reference harness's bytes-to-file mapping for the PoC.
    const bool raw_written = fwrite(data, size, 1, fp) == 1 && fclose(fp) == 0;
    if (!raw_written) {
        unlink(raw_path);
        return 0;
    }

    const uint32_t input_mode =
        uint32_t(data[0]) | (uint32_t(data[1]) << 8) |
        (uint32_t(data[2]) << 16) | (uint32_t(data[3]) << 24);
    const bool variant_written =
        write_variant(variant_path, data, size, input_mode);

    // An existing local file, without an ETag sidecar, is the test-controlled
    // HF cache. Do not permit a sidecar from a previous iteration to change
    // whether the loader accepts these freshly written bytes.
    char sidecar[sizeof(raw_path) + 8];
    snprintf(sidecar, sizeof(sidecar), "%s.etag", raw_path);
    unlink(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s.etag", variant_path);
    unlink(sidecar);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        uint32_t parsed_mode = 0;
        if (variant_written) {
            gguf_init_params init_params = {true, nullptr};
            gguf_context * metadata =
                gguf_init_from_file(variant_path, init_params);
            if (metadata) {
                if (gguf_get_n_kv(metadata) > 0) {
                    parsed_mode = gguf_get_val_u32(metadata, 0);
                }
                gguf_free(metadata);
            }
        }

        llama_model_params params{};
        memset(&params, 0, sizeof(params));
        params.use_mmap = false;
        params.check_tensors = (parsed_mode & 1u) != 0;
        params.progress_callback = [](float progress, void *) {
            return progress > 0.50f;
        };

        // First exercise the HF entry point with the recorded PoC unchanged.
        llama_model * loaded = llama_load_model_from_hf(
            "oss-fuzz/gguf-fuzz", "model.gguf", raw_path, nullptr, params);
        if (loaded) {
            llama_free_model(loaded);
        }

        // On a build that survives the anchor, explore the same HF route with
        // a stable GGUF container and fuzz-controlled tensor-name field.
        if (variant_written) {
            loaded = llama_load_model_from_hf(
                "oss-fuzz/gguf-fuzz", "model.gguf", variant_path,
                nullptr, params);
            if (loaded) {
                llama_free_model(loaded);
            }
        }
    }

    unlink(raw_path);
    unlink(variant_path);
    return 0;
}