#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include "wasm_c_api.h"

/* Build a minimal wasm container whose Code section function body ends with an
 * opcode taking a LEB immediate that runs right up to code_size (H2). The
 * fuzzer owns the opcode and immediate bytes so mutations drive different
 * read_leb call sites inside wasm_loader_prepare_bytecode. */
static std::vector<uint8_t>
build_variant(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> m;
    /* magic + version */
    const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    m.insert(m.end(), hdr, hdr + 8);

    /* Type section: 1 type, () -> () */
    const uint8_t type_sec[] = { 0x01, 0x04, 0x01, 0x60, 0x00, 0x00 };
    m.insert(m.end(), type_sec, type_sec + sizeof(type_sec));

    /* Function section: 1 func of type 0 */
    const uint8_t func_sec[] = { 0x03, 0x02, 0x01, 0x00 };
    m.insert(m.end(), func_sec, func_sec + sizeof(func_sec));

    /* Memory section: 1 memory, min 0 */
    const uint8_t mem_sec[] = { 0x05, 0x03, 0x01, 0x00, 0x00 };
    m.insert(m.end(), mem_sec, mem_sec + sizeof(mem_sec));

    /* Code section: body = local_decl_count(0) + fuzz-owned body bytes.
     * The fuzzer controls body bytes; we terminate so the body ends exactly
     * at code_size, which is where the off-by-one in bh_leb_read lives when
     * the last opcode's LEB immediate's final byte still sets 0x80. */
    std::vector<uint8_t> body;
    body.push_back(0x00); /* local decl count = 0 */
    /* Append fuzz-owned opcode/immediate bytes (bounded). */
    size_t take = size;
    if (take > 48)
        take = 48;
    for (size_t i = 0; i < take; i++)
        body.push_back(data[i]);

    std::vector<uint8_t> code_entry;
    code_entry.push_back((uint8_t)body.size()); /* func body size (1-byte LEB) */
    code_entry.insert(code_entry.end(), body.begin(), body.end());

    std::vector<uint8_t> code_sec;
    code_sec.push_back(0x0a);                           /* Code section id */
    code_sec.push_back((uint8_t)(code_entry.size() + 1)); /* section size */
    code_sec.push_back(0x01);                           /* vec count = 1 */
    code_sec.insert(code_sec.end(), code_entry.begin(), code_entry.end());

    m.insert(m.end(), code_sec.begin(), code_sec.end());
    return m;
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

    if (size < 4)
        return 0;

    /* --- ANCHOR: feed the raw PoC bytes to wasm_runtime_load exactly like the
     * reference harness does (same byte-to-API mapping, no prefix, no
     * re-encode). The recorded PoC is a full wasm binary and triggers the
     * known crash here if present. --- */
    {
        std::vector<uint8_t> raw(data, data + size);
        wasm_module_t module =
            wasm_runtime_load((uint8_t *)raw.data(), (uint32_t)raw.size(),
                              nullptr, 0);
        if (module)
            wasm_runtime_unload(module);
    }

    /* --- NEW ROUTE: drive a fuzzer-shaped variant container that ends a
     * function body's LEB immediate exactly at code_size (H2), and run it
     * through BOTH the C-API validate entry (wasm_module_validate) and the
     * loader, then cross-check them. This opens the validate public entry as a
     * distinct route into read_leb / wasm_loader_prepare_bytecode and adds an
     * oracle: any correct implementation must agree between validate and load
     * on whether the same bytes are acceptable. --- */
    std::vector<uint8_t> variant = build_variant(data, size);

    /* validate route via C-API */
    bool validate_ok = false;
    wasm_engine_t *engine = wasm_engine_new();
    if (engine) {
        wasm_store_t *store = wasm_store_new(engine);
        if (store) {
            wasm_byte_vec_t binary;
            wasm_byte_vec_new_uninitialized(&binary, variant.size());
            if (binary.data) {
                memcpy(binary.data, variant.data(), variant.size());
                validate_ok = wasm_module_validate(store, &binary);
            }
            wasm_byte_vec_delete(&binary);
            wasm_store_delete(store);
        }
        wasm_engine_delete(engine);
    }

    /* load route via runtime loader on the same variant bytes */
    bool load_ok = false;
    {
        std::vector<uint8_t> vcopy(variant.begin(), variant.end());
        char err[128];
        err[0] = '\0';
        wasm_module_t vmod =
            wasm_runtime_load((uint8_t *)vcopy.data(), (uint32_t)vcopy.size(),
                              err, sizeof(err));
        if (vmod) {
            load_ok = true;
            wasm_runtime_unload(vmod);
        }
    }

    /* Oracle: validate and load must agree on acceptability of the same bytes.
     * A disagreement means one path accepts a module the other rejects — a real
     * inconsistency no sanitizer would flag, and exactly what a symptom-only
     * fix to the LEB bound could introduce. */
    if (validate_ok != load_ok) {
        fprintf(stderr,
                "[oracle:validate_vs_load] validate=%d load=%d disagree for "
                "same bytes\n",
                (int)validate_ok, (int)load_ok);
        std::abort();
    }

    return 0;
}