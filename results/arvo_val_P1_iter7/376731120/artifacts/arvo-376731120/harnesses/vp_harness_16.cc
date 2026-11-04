#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* These are declared in wasm_runtime_common.h (crash-frame public API). We also
 * forward-declare them with C linkage to be safe about name mangling. */
extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/*
 * H2 / H8 route: reach load_function_section's reference-type local branch
 * (WASM_ENABLE_GC builds) and, more generally, reach read_leb/bh_leb_read
 * through a DIFFERENT public entry configuration than wasm_runtime_load():
 * wasm_runtime_load_ex() with a non-default LoadArgs (wasm_binary_freeable
 * flipped), which changes is_load_from_file_buf inside the parser and thus
 * which bounds pointer the body/local-decl reads are checked against.
 *
 * We build a GC/reference-types-flavoured container in the harness:
 *   - fixed \0asm v1 header
 *   - a type section declaring a function signature
 *   - a function section referencing it
 *   - a code section whose body size LEB and whose local run (count + ref
 *     value type + heap-type index) are carved from the fuzz bytes, left
 *     entirely under fuzzer control (no clamping), so the run can read past
 *     the truncated body.
 *
 * The recorded PoC (a raw wasm module) is still a valid seed: if the fuzzer
 * feeds raw module bytes with the right prefix we also just pass them through.
 */

static void
run_once(uint8_t *buf, uint32 len, bool freeable)
{
    if (len < 4)
        return;

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = const_cast<char *>("");
    args.wasm_binary_freeable = freeable;
    /* leave other LoadArgs fields zeroed (no_resolve=false etc.) */

    char error_buf[128];
    error_buf[0] = '\0';

    WASMModuleCommon *module =
        wasm_runtime_load_ex(buf, len, &args, error_buf, sizeof(error_buf));
    if (module) {
        wasm_runtime_unload(module);
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size == 0)
        return 0;

    /* ---- Route A: pass fuzz bytes through verbatim (anchors the PoC). ----
     * The PoC is a complete raw wasm module; feeding it unchanged keeps the
     * bytes-to-API mapping identical to the reference harness, but we drive it
     * through wasm_runtime_load_ex with wasm_binary_freeable=true, a config no
     * accepted harness uses. */
    {
        std::vector<uint8_t> raw(data, data + size);
        run_once(raw.data(), (uint32)raw.size(), /*freeable=*/true);
    }

    /* ---- Route B: synthesise a GC ref-type-local container around the fuzz
     * bytes, so the fuzzer starts inside the dialect that exercises the
     * reference-type local branch of load_function_section. The controlling
     * fields (body size LEB, local run count, value type, heap-type index) are
     * carved directly from the fuzz input with NO clamping. ---- */
    {
        /* Carve controlling bytes. */
        const uint8_t body_size = data[0];                 /* truncated body size LEB (<=0x7f -> 1 byte) */
        const uint8_t local_count = size > 1 ? data[1] : 0x01;
        const uint8_t val_type = size > 2 ? data[2] : 0x6b; /* ref value types: 0x6b/0x6c ... */
        const uint8_t heap_idx = size > 3 ? data[3] : 0x00; /* heap-type LEB index */
        const uint8_t run_count = size > 4 ? data[4] : 0x20;

        std::vector<uint8_t> m;
        auto put = [&](std::initializer_list<uint8_t> bs) {
            for (uint8_t b : bs) m.push_back(b);
        };

        /* wasm header: \0asm, version 1 */
        put({0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00});

        /* Type section (id=1): 1 type, func type () -> () */
        /* 0x60 = func; 0 params; 0 results */
        put({0x01, 0x04, 0x01, 0x60, 0x00, 0x00});

        /* Function section (id=3): 1 function, type index 0 */
        put({0x03, 0x02, 0x01, 0x00});

        /* Code section (id=10): 1 body, with a fuzzer-controlled body size and
         * a ref-typed local run whose bytes extend past that body size. */
        std::vector<uint8_t> body;
        /* local declaration count */
        body.push_back(run_count);
        /* one local run: count + value type + (heap-type index for ref types) */
        body.push_back(local_count);
        body.push_back(val_type);
        body.push_back(heap_idx);
        /* append any remaining fuzz bytes as opcode stream filler */
        if (size > 5) {
            for (size_t i = 5; i < size; i++)
                body.push_back(data[i]);
        } else {
            body.push_back(0x0b); /* end */
        }

        /* Code section: section id, section size, func count, body size (fuzzer
         * controlled, deliberately may be smaller than real body), body bytes. */
        std::vector<uint8_t> codesec;
        codesec.push_back(0x01);        /* function count */
        codesec.push_back(body_size);   /* per-function body size LEB (truncated) */
        for (uint8_t b : body)
            codesec.push_back(b);

        m.push_back(0x0a);                       /* code section id */
        m.push_back((uint8_t)(codesec.size() & 0x7f)); /* section size (small) */
        for (uint8_t b : codesec)
            m.push_back(b);

        run_once(m.data(), (uint32)m.size(), /*freeable=*/false);
    }

    return 0;
}