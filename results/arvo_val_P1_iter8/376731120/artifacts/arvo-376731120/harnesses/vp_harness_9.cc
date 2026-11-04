#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include <cstdint>
#include <cstddef>

using namespace std;

/* C-API entry point (public route not yet exercised by the set) */
extern "C" {
#include "wasm_c_api.h"
}

/* Helper: append a single byte */
static void put_u8(std::vector<uint8_t> &v, uint8_t b) { v.push_back(b); }

/* Append an unsigned LEB128 */
static void put_uleb(std::vector<uint8_t> &v, uint64_t val)
{
    do {
        uint8_t byte = val & 0x7f;
        val >>= 7;
        if (val)
            byte |= 0x80;
        v.push_back(byte);
    } while (val);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve controlling fields explicitly; give the fuzzer the whole range. */
    if (size < 3)
        return 0;

    /* These are the fields that drive load_export_section's LEB reads:
     *   - export_count  : number of export entries declared
     *   - name_len      : byte-length of the (first) export name
     *   - export_kind   : export kind byte
     * We take them from the fuzz bytes and DO NOT clamp them to safe values. */
    uint32_t export_count = (uint32_t)data[0];
    uint32_t name_len = (uint32_t)data[1] | ((uint32_t)data[2] << 8);
    const uint8_t *payload = data + 3;
    size_t payload_size = size - 3;

    /* Build a minimal-but-valid WASM module that reaches the Export section:
     *   Type section    : one type () (func type with 1 i32 param, 0 results)
     *   Function section: one function using type 0
     *   Code section    : one body, empty (just end)
     *   Export section  : fuzzer-controlled count + name_len
     */
    std::vector<uint8_t> mod;

    /* WASM magic + version */
    static const uint8_t header[8] = { 0x00, 0x61, 0x73, 0x6d,
                                       0x01, 0x00, 0x00, 0x00 };
    mod.insert(mod.end(), header, header + 8);

    /* Type section (id 1): one func type: (param i32) -> () */
    {
        std::vector<uint8_t> body;
        put_uleb(body, 1);           /* count = 1 type */
        put_u8(body, 0x60);          /* func form */
        put_uleb(body, 1);           /* param count */
        put_u8(body, 0x7f);          /* i32 */
        put_uleb(body, 0);           /* result count */
        put_u8(mod, 0x01);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Function section (id 3): one function, type index 0 */
    {
        std::vector<uint8_t> body;
        put_uleb(body, 1);           /* func count */
        put_uleb(body, 0);           /* type idx 0 */
        put_u8(mod, 0x03);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Code section (id 10): one body: 0 locals, end opcode */
    {
        std::vector<uint8_t> fnbody;
        put_uleb(fnbody, 0);         /* local decl count */
        put_u8(fnbody, 0x0b);        /* end */

        std::vector<uint8_t> body;
        put_uleb(body, 1);           /* func body count */
        put_uleb(body, fnbody.size());
        body.insert(body.end(), fnbody.begin(), fnbody.end());

        put_u8(mod, 0x0a);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Export section (id 7): fuzzer owns count + name_len.
     * We declare an export entry whose name_len LEB may exceed the bytes that
     * actually remain in the section body — exactly the over-declared length
     * field that load_exports / read_leb trusts against a size-derived buf_end.
     */
    {
        std::vector<uint8_t> body;
        put_uleb(body, export_count);   /* UNCLAMPED export count */
        put_uleb(body, name_len);       /* UNCLAMPED name length */
        /* Append whatever fuzz payload remains as the name bytes + kind + idx.
         * These may be far shorter than name_len claims, so the loader's LEB /
         * byte reads walk toward buf_end derived from this section size. */
        body.insert(body.end(), payload, payload + payload_size);

        put_u8(mod, 0x07);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Initialise the runtime once. */
    static bool inited = []() {
        return wasm_runtime_init();
    }();
    if (!inited)
        return 0;

    /* ---- NEW ROUTE: drive the constructed module through the C-API
     * wasm_module_new_ex -> wasm_runtime_load_ex -> wasm_load ->
     * wasm_loader_load -> load -> load_from_sections -> load_export_section.
     * This public entry point is not exercised by the accepted set. ---- */
    try {
        wasm_engine_t *engine = wasm_engine_new();
        if (!engine)
            return 0;

        wasm_store_t *store = wasm_store_new(engine);
        if (!store) {
            wasm_engine_delete(engine);
            return 0;
        }

        wasm_byte_vec_t binary;
        wasm_byte_vec_new_uninitialized(&binary, mod.size());
        if (binary.data) {
            memcpy(binary.data, mod.data(), mod.size());

            LoadArgs args;
            memset(&args, 0, sizeof(args));
            args.name = (char *)"";
            args.wasm_binary_freeable = false;

            wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);
            if (module) {
                wasm_module_delete(module);
            }
        }
        wasm_byte_vec_delete(&binary);

        wasm_store_delete(store);
        wasm_engine_delete(engine);
    } catch (...) {
        return 0;
    }

    return 0;
}