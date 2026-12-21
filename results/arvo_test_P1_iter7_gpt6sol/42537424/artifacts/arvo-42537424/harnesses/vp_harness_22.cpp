#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

static void append_le(std::string & out, uint64_t value, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) {
        out.push_back(static_cast<char>(value >> (8 * i)));
    }
}

static void append_key(std::string & out, const char * key) {
    const size_t length = std::strlen(key);
    append_le(out, length, 8);
    out.append(key, length);
}

static std::string first_split() {
    std::string out("GGUF", 4);
    append_le(out, 3, 4);  // GGUF version
    append_le(out, 0, 8);  // No tensors in the first shard
    append_le(out, 4, 8);  // Four metadata entries

    append_key(out, "general.architecture");
    append_le(out, 8, 4);  // GGUF_TYPE_STRING
    append_le(out, 5, 8);
    out.append("llama", 5);

    append_key(out, "split.count");
    append_le(out, 2, 4);  // GGUF_TYPE_UINT16
    append_le(out, 2, 2);

    append_key(out, "split.no");
    append_le(out, 2, 4);
    append_le(out, 0, 2);

    append_key(out, "split.tensors.count");
    append_le(out, 4, 4);  // GGUF_TYPE_UINT32
    append_le(out, 3, 4);

    out.resize((out.size() + 31) & ~size_t(31), '\0');
    return out;
}

static bool write_file(const char * path, const void * bytes, size_t size) {
    FILE * file = std::fopen(path, "wb");
    if (!file) {
        return false;
    }
    const bool written = size == 0 || std::fwrite(bytes, 1, size, file) == size;
    const bool closed = std::fclose(file) == 0;
    return written && closed;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    static struct Backend {
        Backend()  { llama_backend_init(); }
        ~Backend() { llama_backend_free(); }
    } backend;
    (void) backend;

    if (size > 1024 * 1024) {
        return 0;
    }

    char original[256];
    char shard0[256];
    char shard1[256];
    std::snprintf(original, sizeof(original), "/tmp/libfuzzer.%d", getpid());
    std::snprintf(shard0, sizeof(shard0),
                  "/tmp/libfuzzer-split.%d-00001-of-00002.gguf", getpid());
    std::snprintf(shard1, sizeof(shard1),
                  "/tmp/libfuzzer-split.%d-00002-of-00002.gguf", getpid());

    const std::string header = first_split();
    const bool ready =
        write_file(original, data, size) &&
        write_file(shard0, header.data(), header.size()) &&
        write_file(shard1, data, size);

    if (ready && setjmp(fuzzing_jmp_buf) == 0) {
        // Inspect tensors imported from the fuzzed shard before loading the
        // split model. This exercises the imported-tensor path independently.
        ggml_context * tensor_context = nullptr;
        gguf_init_params import_params = { true, &tensor_context };
        gguf_context * imported = gguf_init_from_file(shard1, import_params);
        if (imported) {
            for (ggml_tensor * tensor = ggml_get_first_tensor(tensor_context);
                 tensor;
                 tensor = ggml_get_next_tensor(tensor_context, tensor)) {
                (void) ggml_nbytes(tensor);
            }
            gguf_free(imported);
        }
        if (tensor_context) {
            ggml_free(tensor_context);
        }

        llama_model_params params = {};
        params.use_mmap = false;
        params.progress_callback = [](float progress, void *) {
            return progress > 0.50f;
        };

        // The fuzz bytes are verbatim in shard 1. Load it through the
        // additional-shard loop before taking the original single-file route.
        llama_model * model = llama_load_model_from_file(shard0, params);
        if (model) {
            llama_free_model(model);
        }

        model = llama_load_model_from_file(original, params);
        if (model) {
            llama_free_model(model);
        }
    }

    unlink(shard1);
    unlink(shard0);
    unlink(original);
    return 0;
}