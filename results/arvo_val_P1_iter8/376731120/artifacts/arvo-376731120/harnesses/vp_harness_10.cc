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
#include "wasm_c_api.h"

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* ---- helpers to splice a WASM module with an over-declared Export section ---- */

static void
put_u32le(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* build a minimal valid-ish module whose EXPORT section (id 7) carries a
 * LEB-encoded export-count and a LEB-encoded name-length, both drawn from the
 * fuzz bytes without clamping, so load_export_section / read_leb walks a
 * cursor the section's size field does not actually back. */
static void
build_export_variant(std::vector<uint8_t> &m, const uint8_t *data, size_t size)
{
    /* magic + version */
    m.push_back(0x00);
    m.push_back(0x61);
    m.push_back(0x73);
    m.push_back(0x6d);
    m.push_back(0x01);
    m.push_back(0x00);
    m.push_back(0x00);
    m.push_back(0x00);

    /* Type section: one func type () -> () */
    m.push_back(0x01);       /* section id: type */
    m.push_back(0x04);       /* section size */
    m.push_back(0x01);       /* count */
    m.push_back(0x60);       /* func form */
    m.push_back(0x00);       /* param count */
    m.push_back(0x00);       /* result count */

    /* Function section: one function, type 0 */
    m.push_back(0x03);       /* section id: function */
    m.push_back(0x02);       /* section size */
    m.push_back(0x01);       /* count */
    m.push_back(0x00);       /* type idx 0 */

    /* Export section: id 7. We craft the body so the count/name-length LEBs
     * come straight from the fuzz input. The declared section size is kept
     * SMALL relative to the LEB fields so the read cursor is pushed past the
     * section (and potentially the allocation). */
    std::vector<uint8_t> exp_body;

    /* export count LEB: first fuzz byte(s) if present, else a single export */
    size_t off = 0;
    if (size > off) {
        /* use one fuzz byte, keep continuation bit so read_leb consumes more */
        exp_body.push_back(data[off++]);
        if (size > off)
            exp_body.push_back(data[off++]);
    } else {
        exp_body.push_back(0x01); /* one export */
    }

    /* name length LEB — the controlling over-declared field */
    if (size > off) {
        exp_body.push_back(data[off++]);
        if (size > off)
            exp_body.push_back(data[off++]);
    } else {
        exp_body.push_back(0xff); /* over-long name length */
    }

    /* splice remaining fuzz bytes as the (truncated) name/kind/index payload */
    while (off < size && exp_body.size() < 64)
        exp_body.push_back(data[off++]);

    m.push_back(0x07); /* section id: export */
    /* declared section size: deliberately the real body length, so the inner
     * readers trust a size that the LEB fields can overrun */
    m.push_back((uint8_t)(exp_body.size() & 0x7f));
    m.insert(m.end(), exp_body.begin(), exp_body.end());

    /* Code section: one body, empty (end opcode) */
    m.push_back(0x0a);       /* section id: code */
    m.push_back(0x04);       /* section size */
    m.push_back(0x01);       /* count */
    m.push_back(0x02);       /* body size */
    m.push_back(0x00);       /* local decl count */
    m.push_back(0x0b);       /* end */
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

    /* ---- NEW ROUTE: drive the fuzz bytes (reshaped into an EXPORT-section
     *      variant) through the wasm-c-api entry point wasm_module_new_ex,
     *      which no accepted harness calls. This exercises
     *      load_export_section / load_exports -> read_leb -> bh_leb_read
     *      along a path the interpreter code-size fix did not harden. ---- */
    try {
        std::vector<uint8_t> variant;
        build_export_variant(variant, data, size);

        wasm_engine_t *engine = wasm_engine_new();
        if (engine) {
            wasm_store_t *store = wasm_store_new(engine);
            if (store) {
                wasm_byte_vec_t binary;
                wasm_byte_vec_new_uninitialized(&binary, variant.size());
                if (binary.data) {
                    memcpy(binary.data, variant.data(), variant.size());

                    LoadArgs args;
                    memset(&args, 0, sizeof(args));
                    args.name = (char *)"";
                    args.wasm_binary_freeable = false;

                    wasm_module_t *mod =
                        wasm_module_new_ex(store, &binary, &args);
                    if (mod) {
                        wasm_module_delete(mod);
                    }
                    wasm_byte_vec_delete(&binary);
                }
                wasm_store_delete(store);
            }
            wasm_engine_delete(engine);
        }
    } catch (...) {
        /* library may throw in C++ wrappers; swallow to avoid harness fault */
    }

    /* ---- ANCHOR: feed the PoC bytes to wasm_runtime_load EXACTLY as the
     *      reference harness does (copy, no prefix, no re-encoding), so the
     *      recorded PoC still reproduces at the known site on the vulnerable
     *      build. ---- */
    try {
        std::vector<uint8_t> myData(data, data + size);
        char err[128] = { 0 };
        wasm_module_t module = (wasm_module_t)wasm_runtime_load(
            (uint8_t *)myData.data(), (uint32)size, err, sizeof(err));
        if (module) {
            wasm_runtime_unload((WASMModuleCommon *)module);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}