#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// These declarations match the GGUF API used by the model loader.
struct gguf_context;
struct ggml_context;
struct gguf_init_params {
    bool no_alloc;
    struct ggml_context ** ctx;
};
extern "C" struct gguf_context * gguf_init_from_file(
    const char * fname, struct gguf_init_params params);
extern "C" const char * gguf_get_val_str(
    const struct gguf_context * ctx, int key_id);
extern "C" void gguf_free(struct gguf_context * ctx);

jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

namespace {

struct Backend {
    Backend() { llama_backend_init(); }
    ~Backend() { llama_backend_free(); }
};

void u16(std::vector<uint8_t> & out, uint16_t value) {
    for (unsigned i = 0; i < 2; ++i) out.push_back(uint8_t(value >> (8 * i)));
}

void u32(std::vector<uint8_t> & out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(uint8_t(value >> (8 * i)));
}

void u64(std::vector<uint8_t> & out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(uint8_t(value >> (8 * i)));
}

void bytes(std::vector<uint8_t> & out, const char * text) {
    const size_t length = std::strlen(text);
    u64(out, length);
    out.insert(out.end(), text, text + length);
}

void key_u16(std::vector<uint8_t> & out, const char * key, uint16_t value) {
    bytes(out, key);
    u32(out, 2); // GGUF_TYPE_UINT16
    u16(out, value);
}

void key_i32(std::vector<uint8_t> & out, const char * key, uint32_t value) {
    bytes(out, key);
    u32(out, 5); // GGUF_TYPE_INT32
    u32(out, value);
}

void tensor(std::vector<uint8_t> & out, const uint8_t * name,
            size_t name_length) {
    u64(out, name_length);
    out.insert(out.end(), name, name + name_length);
    u32(out, 1); // One dimension
    u64(out, 1); // One element
    u32(out, 0); // GGML_TYPE_F32
    u64(out, 0); // Offset within this shard's data section
}

void header(std::vector<uint8_t> & out, uint64_t tensors,
            uint64_t keys) {
    out.insert(out.end(), {'G', 'G', 'U', 'F'});
    u32(out, 3);
    u64(out, tensors);
    u64(out, keys);
}

void finish_one_f32_tensor(std::vector<uint8_t> & out) {
    while (out.size() % 32) out.push_back(0);
    u32(out, 0);
}

std::vector<uint8_t> first_shard(uint32_t total_tensors) {
    std::vector<uint8_t> out;
    header(out, 1, 4);

    bytes(out, "general.architecture");
    u32(out, 8); // GGUF_TYPE_STRING
    bytes(out, "llama");

    key_u16(out, "split.count", 2);
    key_u16(out, "split.no", 0);
    key_i32(out, "split.tensors.count", total_tensors);

    static const uint8_t name[] = "first.weight";
    tensor(out, name, sizeof(name) - 1);
    finish_one_f32_tensor(out);
    return out;
}

bool write_bytes(const char * path, const uint8_t * data, size_t size) {
    FILE * fp = std::fopen(path, "wb");
    if (!fp) return false;
    const bool ok = size == 0 || std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    return ok;
}

bool write_bytes(const char * path, const std::vector<uint8_t> & data) {
    return write_bytes(path, data.data(), data.size());
}

void load(const char * path, llama_model_params params) {
    if (setjmp(fuzzing_jmp_buf) == 0) {
        auto * model = llama_load_model_from_file(path, params);
        if (model) llama_free_model(model);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    static Backend backend;

    char raw_path[256];
    char prefix[256];
    char first_path[256];
    char second_path[256];
    std::snprintf(raw_path, sizeof(raw_path), "/tmp/libfuzzer.%d", getpid());
    std::snprintf(prefix, sizeof(prefix), "/tmp/libfuzzer.%d.split", getpid());

    if (llama_split_path(first_path, sizeof(first_path), prefix, 0, 2) <= 0 ||
        llama_split_path(second_path, sizeof(second_path), prefix, 1, 2) <= 0) {
        return 0;
    }

    // Preserve the reference target's verbatim bytes-to-file mapping.
    if (!write_bytes(raw_path, data, size) ||
        !write_bytes(second_path, data, size)) {
        unlink(raw_path);
        unlink(second_path);
        return 0;
    }

    // The PoC's GGUF header supplies its tensor count. An incorrect count
    // affects only the later split-count check, after the shard tensor loop.
    uint32_t raw_tensors = 0;
    if (size >= 12) {
        for (unsigned i = 0; i < 4; ++i)
            raw_tensors |= uint32_t(data[8 + i]) << (8 * i);
    }

    auto first = first_shard(raw_tensors + 1);
    if (write_bytes(first_path, first)) {
        auto params = llama_model_params{};
        std::memset(&params, 0, sizeof(params));
        params.use_mmap = false;
        params.progress_callback = [](float progress, void *) {
            return progress > 0.50f;
        };

        // Read a real GGUF string value from the scaffold. Its parsed value
        // also supplies bytes for the constructed second-shard tensor below.
        std::string architecture;
        if (setjmp(fuzzing_jmp_buf) == 0) {
            const gguf_init_params init = {true, nullptr};
            gguf_context * ctx = gguf_init_from_file(first_path, init);
            if (ctx) {
                const char * value = gguf_get_val_str(ctx, 0);
                if (value) architecture = value;
                gguf_free(ctx);
            }
        }

        // Enter the additional-shard tensor loop with the unmodified PoC
        // occupying the second split path, before the anchored single-file
        // call can reproduce its already-known crash.
        load(first_path, params);

        if (size != 0 && architecture == "llama") {
            // The first fuzz byte controls the entire GGUF name-length range
            // 0..255. At the PoC seed it is 71, exceeding ggml's name field.
            const size_t name_length = data[0];
            std::vector<uint8_t> name;
            name.reserve(name_length);
            for (size_t i = 0; i < name_length; ++i) {
                if (i < 64) {
                    name.push_back('w');
                } else if (i - 64 < architecture.size()) {
                    name.push_back(uint8_t(architecture[i - 64]));
                } else {
                    name.push_back(data[(i - 64 - architecture.size()) % size]);
                }
            }

            std::vector<uint8_t> second;
            header(second, 1, 0);
            tensor(second, name.data(), name.size());
            finish_one_f32_tensor(second);

            first = first_shard(2);
            if (write_bytes(first_path, first) &&
                write_bytes(second_path, second)) {
                load(first_path, params);
            }
        }

        // Keep the recorded input's original, unsplit API route as an anchor.
        load(raw_path, params);
    }

    unlink(first_path);
    unlink(second_path);
    unlink(raw_path);
    return 0;
}