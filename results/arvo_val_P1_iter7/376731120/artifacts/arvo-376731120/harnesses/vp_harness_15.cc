#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

using namespace std;

/* Public C-API entry points not yet exercised by the accepted set.
 * We drive the GC/reference-types container through wasm_module_new_ex
 * (wasm C-API module constructor), which routes to wasm_runtime_load_ex
 * with a LoadArgs that flips wasm_binary_freeable, and then through
 * wasm_module_validate as a second route into the same loader. */
extern "C" {
wasm_engine_t *wasm_engine_new(void);
void wasm_engine_delete(wasm_engine_t *);
wasm_store_t *wasm_store_new(wasm_engine_t *);
void wasm_store_delete(wasm_store_t *);

/* wasm_byte_vec_t helpers from wasm_c_api */
void wasm_byte_vec_new_uninitialized(wasm_byte_vec_t *, size_t);
void wasm_byte_vec_delete(wasm_byte_vec_t *);

wasm_module_t *wasm_module_new_ex(wasm_store_t *store, wasm_byte_vec_t *binary,
                                  LoadArgs *args);
void wasm_module_delete(wasm_module_t *);
bool wasm_module_validate(wasm_store_t *store, const wasm_byte_vec_t *binary);
}

/* Build a GC/reference-types-capable wasm module container in-harness.
 *
 * Layout:
 *   \0asm  v1
 *   type section: 1 type, func, 1 param (fuzzer-chosen value type), 0 results
 *   func section: 1 function -> type 0
 *   code section: 1 body whose *declared body size* is carved from fuzz bytes
 *                 (left unclamped so a truncated body overreads), with a local
 *                 declaration using a ref value type (0x6b/0x6c) followed by a
 *                 heap-type LEB taken from fuzz bytes.
 *
 * The fuzzer owns the body-size byte, the local value type, the heap-type
 * bytes and the trailing opcode stream, so it can violate the
 * body-size-vs-code-section-end assumption in load_function_section's
 * ref-type local branch.
 */
static void
build_gc_module(const uint8_t *data, size_t size, std::vector<uint8_t> &out)
{
    /* Carve controlling fields from the front of the fuzz input. */
    uint8_t body_size = (size > 0) ? data[0] : 0x01; /* declared body size LEB */
    uint8_t param_vt = (size > 1) ? data[1] : 0x7d;  /* param value type */
    uint8_t local_vt = (size > 2) ? data[2] : 0x6b;  /* ref value type for local */
    uint8_t heap_t0 = (size > 3) ? data[3] : 0x70;   /* heap type LEB byte */
    uint8_t heap_t1 = (size > 4) ? data[4] : 0x00;   /* extra heap type byte */

    const uint8_t *payload = (size > 5) ? data + 5 : data;
    size_t payload_len = (size > 5) ? size - 5 : 0;

    /* \0asm v1 header */
    static const uint8_t hdr[] = { 0x00, 0x61, 0x73, 0x6d,
                                   0x01, 0x00, 0x00, 0x00 };
    out.insert(out.end(), hdr, hdr + sizeof(hdr));

    /* Type section (id 1): one func type, 1 param, 0 results */
    {
        std::vector<uint8_t> sec;
        sec.push_back(0x01);     /* count = 1 type */
        sec.push_back(0x60);     /* func */
        sec.push_back(0x01);     /* param count = 1 */
        sec.push_back(param_vt); /* param value type (fuzzer owned) */
        sec.push_back(0x00);     /* result count = 0 */
        out.push_back(0x01);                 /* section id: type */
        out.push_back((uint8_t)sec.size());  /* section size */
        out.insert(out.end(), sec.begin(), sec.end());
    }

    /* Function section (id 3): one function using type 0 */
    {
        std::vector<uint8_t> sec;
        sec.push_back(0x01); /* count = 1 function */
        sec.push_back(0x00); /* type index 0 */
        out.push_back(0x03);
        out.push_back((uint8_t)sec.size());
        out.insert(out.end(), sec.begin(), sec.end());
    }

    /* Code section (id 10): one body whose declared body size is fuzzer owned
     * and whose local run uses a ref value type + heap-type LEB. The body
     * content deliberately extends beyond `body_size` so that a loader which
     * bounds a ref-type local read by the section end rather than the body end
     * overreads. */
    {
        std::vector<uint8_t> body;
        /* local declaration count */
        body.push_back(0x01);       /* 1 local run */
        body.push_back(0x20);       /* run count = 0x20 (matches PoC shape) */
        body.push_back(local_vt);   /* ref value type (0x6b/0x6c) */
        body.push_back(heap_t0);    /* heap-type LEB (fuzzer owned) */
        body.push_back(heap_t1);    /* possibly a second LEB byte */
        /* opcode stream: local.get with a truncated/oversized immediate */
        body.push_back(0x20);       /* local.get */
        /* append fuzzer payload as the remaining opcode/immediate bytes */
        for (size_t i = 0; i < payload_len && body.size() < 4096; i++)
            body.push_back(payload[i]);
        body.push_back(0x0b);       /* end */

        /* The declared body-size LEB is carved directly from the fuzz input
         * and NOT clamped to body.size() -- this is the field under test. */
        std::vector<uint8_t> sec;
        sec.push_back(0x01);        /* function body count = 1 */
        sec.push_back(body_size);   /* declared body size (fuzzer owned) */
        sec.insert(sec.end(), body.begin(), body.end());

        out.push_back(0x0a);        /* section id: code */
        /* section size: use real content length so the section parser accepts
         * it; the mismatch we exercise is body_size vs actual body length. */
        size_t secsz = sec.size();
        /* encode section size as LEB (may exceed one byte) */
        do {
            uint8_t b = secsz & 0x7f;
            secsz >>= 7;
            if (secsz)
                b |= 0x80;
            out.push_back(b);
        } while (secsz);
        out.insert(out.end(), sec.begin(), sec.end());
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    static wasm_engine_t *engine = nullptr;
    if (!inited) {
        wasm_runtime_init();
        engine = wasm_engine_new();
        inited = true;
    }
    if (!engine)
        return 0;

    /* Construct the GC/ref-types container around the fuzz bytes. */
    std::vector<uint8_t> mod;
    build_gc_module(data, size, mod);
    if (mod.empty())
        return 0;

    wasm_store_t *store = wasm_store_new(engine);
    if (!store)
        return 0;

    /* Route 1 (new): wasm C-API module constructor -> wasm_runtime_load_ex
     * with a LoadArgs that flips wasm_binary_freeable. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, mod.size());
    if (binary.data) {
        memcpy(binary.data, mod.data(), mod.size());

        /* Route 2 (new): validate path through the C-API before constructing,
         * driving the same bytes through wasm_module_validate -> load. */
        (void)wasm_module_validate(store, &binary);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        /* flip binary-freeable to exercise the alternate is_load_from_file_buf
         * configuration the loader keys off. */
        args.wasm_binary_freeable = true;

        wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);
        if (module) {
            wasm_module_delete(module);
        }

        wasm_byte_vec_delete(&binary);
    }

    wasm_store_delete(store);
    return 0;
}