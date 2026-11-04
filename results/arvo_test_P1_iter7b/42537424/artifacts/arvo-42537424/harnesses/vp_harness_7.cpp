#include "llama.h"
#include <iostream>
#include <setjmp.h>
#include <unistd.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "ggml.h"

jmp_buf fuzzing_jmp_buf;
extern "C" void __wrap_abort(void) { longjmp(fuzzing_jmp_buf, 1); }

// Serialize a little-endian value.
static void put_u32(std::string &s, uint32_t v) {
    for (int i = 0; i < 4; i++) s.push_back((char)((v >> (8 * i)) & 0xff));
}
static void put_u64(std::string &s, uint64_t v) {
    for (int i = 0; i < 8; i++) s.push_back((char)((v >> (8 * i)) & 0xff));
}
static void put_gguf_str(std::string &s, const char *p, uint64_t len) {
    put_u64(s, len);
    s.append(p, (size_t)len);
}

// Build a minimal valid-ish GGUF v3 file with one tensor whose info name length
// is controlled by the fuzzer (specifically coaxed to be >= GGML_MAX_NAME=64),
// so that gguf_init_from_file truncates it into the 64-byte ggml tensor name
// while the stored gguf info name differs -> round-trip failure.
static std::string build_gguf(const uint8_t *data, size_t size) {
    std::string s;

    // --- header ---
    s.append("GGUF", 4);
    put_u32(s, 3); // version

    const uint64_t n_tensors = 1;
    const uint64_t n_kv      = 0;
    put_u64(s, n_tensors);
    put_u64(s, n_kv);

    // --- tensor info ---
    // Carve the name length from the first 2 bytes of the fuzz input, then
    // let the rest of the input supply name bytes. We deliberately do NOT clamp
    // the length to a safe value; we only make sure we actually have bytes to
    // write so gguf parsing proceeds.
    uint32_t namelen = 64; // default: right at the truncation boundary
    if (size >= 2) {
        namelen = (uint32_t)(data[0] | ((uint32_t)data[1] << 8));
        // Keep name length in a region that reaches/exceeds GGML_MAX_NAME but
        // doesn't make the file absurd; fuzzer still has full range of low bits.
        namelen = 60 + (namelen % 80); // in [60,139]
    }

    // Name bytes: prefer bytes from the payload, fall back to a repeating pattern.
    std::string name;
    name.resize(namelen);
    const uint8_t *payload = (size > 2) ? data + 2 : data;
    size_t payload_sz = (size > 2) ? size - 2 : 0;
    for (uint32_t i = 0; i < namelen; i++) {
        uint8_t c = payload_sz ? payload[i % payload_sz] : (uint8_t)('a' + (i % 26));
        // keep printable-ish, avoid NUL inside the name
        if (c == 0) c = (uint8_t)('a' + (i % 26));
        name[i] = (char)c;
    }

    put_gguf_str(s, name.data(), namelen);

    // n_dims
    const uint32_t n_dims = 1;
    put_u32(s, n_dims);
    // ne[0]
    put_u64(s, 1);
    // type = GGML_TYPE_F32 (0)
    put_u32(s, 0);
    // offset = 0
    put_u64(s, 0);

    // --- alignment / data section ---
    // gguf default alignment is 32; pad to alignment, then provide tensor data.
    const size_t align = 32;
    while (s.size() % align != 0) s.push_back('\0');

    // one F32 element = 4 bytes of tensor data
    put_u32(s, 0);

    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        llama_backend_init();
        initialized = true;
    }

    if (size < 2) return 0;

    std::string gguf = build_gguf(data, size);

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h6.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(gguf.data(), gguf.size(), 1, fp);
    fclose(fp);

    if (setjmp(fuzzing_jmp_buf) == 0) {
        // ---- NEW ROUTE: parse the crafted GGUF directly and run the
        // name-round-trip oracle before touching the vulnerable loader path. ----
        struct ggml_context *ggctx = NULL;
        struct gguf_init_params gparams;
        gparams.no_alloc = true;
        gparams.ctx      = &ggctx;

        struct gguf_context *gctx = gguf_init_from_file(filename, gparams);
        if (gctx != NULL) {
            if (ggctx != NULL) {
                // Walk every tensor built from this gguf context and verify the
                // invariant llama_tensor_weight relies on: the ggml tensor name
                // must round-trip back to a valid gguf info index. This is true
                // of ANY correct implementation, because each ggml tensor was
                // created from that same gguf context. The truncation bug breaks
                // it silently (gguf_find_tensor returns -1) which is exactly the
                // precondition for the heap-buffer-overflow in the loader.
                for (struct ggml_tensor *cur = ggml_get_first_tensor(ggctx);
                     cur != NULL;
                     cur = ggml_get_next_tensor(ggctx, cur)) {
                    const char *tname = ggml_get_name(cur);
                    int idx = gguf_find_tensor(gctx, tname);
                    if (idx < 0) {
                        fprintf(stderr,
                            "[oracle:name_roundtrip] ggml tensor name '%s' "
                            "does not resolve back to a gguf info index "
                            "(gguf_find_tensor returned %d); "
                            "llama_tensor_weight would index infos[-1]\n",
                            tname, idx);
                        std::abort();
                    }
                }
            }
            gguf_free(gctx);
            if (ggctx != NULL) {
                ggml_free(ggctx);
            }
        }

        // ---- ANCHOR: drive the same crafted bytes through the real public
        // loader, reaching llama_model_loader -> llama_tensor_weight ->
        // gguf_get_tensor_offset. On the fixed build the oracle above has
        // already run; here we let the loader explore from the same state. ----
        auto params = llama_model_params{};
        memset(&params, 0x0, sizeof(struct llama_model_params));
        params.use_mmap = false;
        params.vocab_only = false;
        params.progress_callback = [](float progress, void *ctx) {
            (void)ctx;
            return progress > 0.50;
        };

        auto *model = llama_load_model_from_file(filename, params);
        if (model != nullptr) {
            llama_free_model(model);
        }
    }

    unlink(filename);
    return 0;
}