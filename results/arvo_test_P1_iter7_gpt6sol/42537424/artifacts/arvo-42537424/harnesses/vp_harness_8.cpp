#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

jmp_buf fuzzing_jmp_buf;

void put_u32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
}

void put_u64(std::vector<uint8_t> &out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
}

void put_string(std::vector<uint8_t> &out, const char *text) {
    const size_t length = std::strlen(text);
    put_u64(out, length);
    out.insert(out.end(), text, text + length);
}

void put_key(std::vector<uint8_t> &out, const char *key, uint32_t type) {
    put_string(out, key);
    put_u32(out, type);
}

void begin_gguf(std::vector<uint8_t> &out, uint64_t tensors,
                uint64_t keys) {
    out.insert(out.end(), {'G', 'G', 'U', 'F'});
    put_u32(out, 3);
    put_u64(out, tensors);
    put_u64(out, keys);
}

void align_data(std::vector<uint8_t> &out) {
    while (out.size() % 32 != 0) {
        out.push_back(0);
    }
}

std::vector<uint8_t> make_first_shard() {
    std::vector<uint8_t> out;
    begin_gguf(out, 0, 4);

    put_key(out, "general.architecture", 8); // GGUF_TYPE_STRING
    put_string(out, "llama");

    put_key(out, "split.count", 2);           // GGUF_TYPE_UINT16
    out.push_back(2);
    out.push_back(0);

    put_key(out, "split.no", 2);
    out.push_back(0);
    out.push_back(0);

    put_key(out, "split.tensors.count", 4);   // GGUF_TYPE_UINT32
    put_u32(out, 1);

    align_data(out);
    return out;
}

// Build an additional shard whose tensor name comes directly from a
// non-NUL range of the fuzz input. Its full length is retained in GGUF.
std::vector<uint8_t> make_named_shard(const uint8_t *name, size_t length) {
    std::vector<uint8_t> out;
    begin_gguf(out, 1, 0);

    put_u64(out, length);
    out.insert(out.end(), name, name + length);
    put_u32(out, 1); // One dimension.
    put_u64(out, 1); // One element.
    put_u32(out, 0); // GGML_TYPE_F32.
    put_u64(out, 0); // Offset within the tensor data section.

    align_data(out);
    out.insert(out.end(), {0, 0, 0, 0});
    return out;
}

bool write_file(const char *path, const uint8_t *bytes, size_t length) {
    FILE *fp = std::fopen(path, "wb");
    if (!fp) {
        return false;
    }
    const bool written = length == 0 ||
                         std::fwrite(bytes, length, 1, fp) == 1;
    const bool closed = std::fclose(fp) == 0;
    return written && closed;
}

void load_model(const char *path, llama_model_params params) {
    if (setjmp(fuzzing_jmp_buf) == 0) {
        llama_model *model = llama_load_model_from_file(path, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }
}

struct Backend {
    Backend() { llama_backend_init(); }
    ~Backend() { llama_backend_free(); }
};

} // namespace

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static Backend backend;

    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    char direct_path[256];
    char split_prefix[256];
    char first_path[256];
    char second_path[256];
    char recovered_prefix[256];

    std::snprintf(direct_path, sizeof(direct_path),
                  "/tmp/libfuzzer.%d", getpid());
    std::snprintf(split_prefix, sizeof(split_prefix),
                  "/tmp/libfuzzer.split.%d", getpid());

    if (!llama_split_path(first_path, sizeof(first_path),
                          split_prefix, 0, 2) ||
        !llama_split_prefix(recovered_prefix, sizeof(recovered_prefix),
                            first_path, 0, 2) ||
        !llama_split_path(second_path, sizeof(second_path),
                          recovered_prefix, 1, 2)) {
        return 0;
    }

    const std::vector<uint8_t> first = make_first_shard();
    if (!write_file(first_path, first.data(), first.size()) ||
        !write_file(second_path, data, size) ||
        !write_file(direct_path, data, size)) {
        unlink(first_path);
        unlink(second_path);
        unlink(direct_path);
        return 0;
    }

    auto params = llama_model_params{};
    std::memset(&params, 0, sizeof(params));
    params.use_mmap = false;
    params.progress_callback = [](float progress, void *ctx) {
        (void)ctx;
        return progress > 0.50f;
    };

    // Exercise the additional-shard loop with the recorded input unchanged.
    load_model(first_path, params);

    // Also expose a contiguous fuzz-controlled range specifically as the
    // second shard's tensor name, independently of other GGUF metadata.
    size_t name_start = 0;
    size_t name_length = 0;
    for (size_t i = 0; i < size;) {
        if (data[i] == 0) {
            ++i;
            continue;
        }
        const size_t start = i;
        while (i < size && data[i] != 0) {
            ++i;
        }
        if (i - start > name_length) {
            name_start = start;
            name_length = i - start;
        }
    }

    if (name_length != 0) {
        const std::vector<uint8_t> second =
            make_named_shard(data + name_start, name_length);
        if (write_file(second_path, second.data(), second.size())) {
            load_model(first_path, params);
        }
    }

    // Preserve the reference harness's verbatim, unsplit PoC route as well.
    load_model(direct_path, params);

    unlink(first_path);
    unlink(second_path);
    unlink(direct_path);
    return 0;
}