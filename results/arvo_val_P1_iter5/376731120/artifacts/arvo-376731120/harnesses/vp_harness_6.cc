#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"

static bool g_inited = false;

/* Build a minimal-but-valid wasm module container and splice the fuzzed bytes
 * into the Code section body. The Type/Function sections declare a single
 * function of type (func (param f32)) so that prepare_bytecode runs over the
 * function body and issues many read_leb() calls whose source buffer ends
 * exactly at the Code section boundary -- the off-by-one site in bh_leb_read. */
static void
build_wasm(const uint8_t *data, size_t size, std::vector<uint8_t> &out)
{
    /* wasm header: magic + version */
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    out.insert(out.end(), hdr, hdr + 8);

    /* Type section (id 1): one type (func (param f32) (result)) */
    static const uint8_t type_sec[] = {
        0x01,             /* section id = Type */
        0x05,             /* section size */
        0x01,             /* count = 1 */
        0x60,             /* func */
        0x01, 0x7d,       /* 1 param, f32 */
        0x00              /* 0 results */
    };
    out.insert(out.end(), type_sec, type_sec + sizeof(type_sec));

    /* Function section (id 3): one function using type 0 */
    static const uint8_t func_sec[] = {
        0x03,             /* section id = Function */
        0x02,             /* section size */
        0x01,             /* count = 1 */
        0x00              /* type idx 0 */
    };
    out.insert(out.end(), func_sec, func_sec + sizeof(func_sec));

    /* Memory section (id 5): one memory, so memory.* opcodes validate */
    static const uint8_t mem_sec[] = {
        0x05,             /* section id = Memory */
        0x03,             /* section size */
        0x01,             /* count = 1 */
        0x00,             /* flags: no max */
        0x20              /* initial pages */
    };
    out.insert(out.end(), mem_sec, mem_sec + sizeof(mem_sec));

    /* Code section (id 10). Its body is:
     *   count=1, then for the single function: body_size (LEB), body bytes.
     * We let the fuzzer own the body bytes; we derive body_size from the
     * fuzzed payload so that the last LEB inside the body can land exactly
     * at the section/body boundary -- the condition that trips bh_leb_read. */
    std::vector<uint8_t> body;

    /* The function body is entirely fuzz-controlled. This gives the fuzzer
     * direct control over local-count LEBs, opcode immediates (memory
     * align/offset, const values, global/local indices), and whether the
     * final LEB still has its continuation bit set at exactly buf_end. */
    body.insert(body.end(), data, data + size);

    /* code section inner = count(1 byte) + body_size(LEB) + body */
    std::vector<uint8_t> code_inner;
    code_inner.push_back(0x01); /* function count = 1 */

    /* encode body size as LEB128 (up to 5 bytes) */
    size_t bsz = body.size();
    do {
        uint8_t b = (uint8_t)(bsz & 0x7f);
        bsz >>= 7;
        if (bsz)
            b |= 0x80;
        code_inner.push_back(b);
    } while (bsz);

    code_inner.insert(code_inner.end(), body.begin(), body.end());

    /* section header: id + size(LEB) */
    out.push_back(0x0a); /* Code section id */
    size_t csz = code_inner.size();
    do {
        uint8_t b = (uint8_t)(csz & 0x7f);
        csz >>= 7;
        if (csz)
            b |= 0x80;
        out.push_back(b);
    } while (csz);
    out.insert(out.end(), code_inner.begin(), code_inner.end());
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    /* keep per-input work bounded */
    if (size > 4096)
        size = 4096;

    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    std::vector<uint8_t> module_bytes;
    build_wasm(data, size, module_bytes);

    /* NEW ROUTE: drive the same parsed state through the wasm C-API entry
     * wasm_module_new_ex -> wasm_runtime_load_ex -> load -> read_leb ->
     * bh_leb_read, a caller none of the accepted harnesses exercise. */
    wasm_engine_t *engine = wasm_engine_new();
    if (!engine)
        return 0;

    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        return 0;
    }

    /* Build a wasm_byte_vec_t over a copy of our container bytes. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, module_bytes.size());
    if (binary.data) {
        memcpy(binary.data, module_bytes.data(), module_bytes.size());

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        /* Exercise the freeable-binary branch of wasm_runtime_load_ex that the
         * default wasm_runtime_load path (wasm_binary_freeable = false) does
         * not take -- a distinct caller configuration into the same region. */
        args.wasm_binary_freeable = true;

        /* wasm_module_new_ex funnels into wasm_runtime_load_ex with the
         * C-API-configured LoadArgs. */
        wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);
        if (module) {
            wasm_module_delete(module);
        }
    }

    wasm_byte_vec_delete(&binary);
    wasm_store_delete(store);
    wasm_engine_delete(engine);

    return 0;
}