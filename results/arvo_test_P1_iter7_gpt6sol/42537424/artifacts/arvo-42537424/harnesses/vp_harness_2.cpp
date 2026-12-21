#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include "common.h"
#include <cstdio>
#include <cstring>
#include <tuple>
#include <vector>

static jmp_buf fuzzing_jmp_buf;

extern "C" void __wrap_abort(void) {
    longjmp(fuzzing_jmp_buf, 1);
}

static void append_u32(std::vector<uint8_t> & out, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
}

static void append_u64(std::vector<uint8_t> & out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
}

static void append_string(std::vector<uint8_t> & out, const char * value) {
    const size_t length = std::strlen(value);
    append_u64(out, length);
    out.insert(out.end(), value, value + length);
}

static void release_result(
        const std::tuple<llama_model *, llama_context *> & result) {
    if (std::get<1>(result) != nullptr) {
        llama_free(std::get<1>(result));
    }
    if (std::get<0>(result) != nullptr) {
        llama_free_model(std::get<0>(result));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
    struct Backend {
        Backend() { llama_backend_init(); }
        ~Backend() { llama_backend_free(); }
    };
    static Backend backend;

    if (size > 1024 * 1024) {
        return 0;
    }

    char filename[256];
    char variant_filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    std::sprintf(variant_filename, "/tmp/libfuzzer.%d.variant", getpid());

    FILE * fp = std::fopen(filename, "wb");
    if (fp == nullptr) {
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    // Construct before setjmp so an intercepted library abort does not skip
    // this vector's destructor.
    std::vector<uint8_t> variant;
    bool variant_written = false;
    gpt_params params;
    params.model = filename;

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // The recorded GGUF is passed verbatim through the common-layer
        // local-model entry point, rather than directly to the model loader.
        release_result(llama_init_from_gpt_params(params));

        if (size >= 3) {
            // A second, minimal GGUF keeps the name-length and name bytes
            // under fuzz control after the original file has been handled.
            const size_t requested = static_cast<size_t>(data[0]) |
                                     (static_cast<size_t>(data[1]) << 8);
            const size_t available = size - 2;
            const size_t name_length =
                requested < available ? requested : available;

            variant.insert(variant.end(), {'G', 'G', 'U', 'F'});
            append_u32(variant, 3);  // GGUF version
            append_u64(variant, 1);  // tensor count
            append_u64(variant, 1);  // metadata count

            append_string(variant, "general.architecture");
            append_u32(variant, 8);  // GGUF string value
            append_string(variant, "llama");

            append_u64(variant, name_length);
            variant.insert(variant.end(), data + 2, data + 2 + name_length);
            append_u32(variant, 1);  // dimensions
            append_u64(variant, 1);  // elements
            append_u32(variant, 0);  // F32
            append_u64(variant, 0);  // tensor data offset

            while (variant.size() % 32 != 0) {
                variant.push_back(0);
            }
            append_u32(variant, 0);  // one F32 tensor element

            FILE * vf = std::fopen(variant_filename, "wb");
            if (vf != nullptr) {
                variant_written =
                    std::fwrite(variant.data(), variant.size(), 1, vf) == 1;
                std::fclose(vf);
                if (variant_written) {
                    params.model = variant_filename;
                    release_result(llama_init_from_gpt_params(params));
                }
            }
        }
    }

    if (variant_written) {
        unlink(variant_filename);
    }
    unlink(filename);
    return 0;
}