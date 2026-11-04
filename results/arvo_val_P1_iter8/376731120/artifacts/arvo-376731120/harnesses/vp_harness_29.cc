#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <vector>

/*
 * H5 route: drive the AOT INIT_DATA family through the C-API entry point
 * wasm_module_new_ex (wasm_c_api.c), which no accepted harness calls, and
 * which reaches wasm_runtime_load_ex -> aot_load_from_aot_file -> load ->
 * load_from_sections -> load_init_data_section via a different public API
 * surface than the plain wasm_runtime_load path.
 *
 * We build an AOT container in-harness (magic+version, TARGET_INFO section,
 * then INIT_DATA section) and let the fuzzer own the INIT_DATA body — the
 * data-segment count / length fields that load_init_data_section trusts
 * against a size-derived buf_end. The controlling fields are carved from the
 * fuzz bytes without clamping, so a count/length larger than the real body
 * walks the reader past the allocation.
 *
 * The PoC (a WASM bytecode module) still flows unchanged through
 * wasm_module_new_ex: get_package_type will route it to the interpreter
 * loader, preserving the anchored byte-to-API mapping; our AOT construction
 * only kicks in when the fuzzer mutates toward the AOT magic.
 */

#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6141 /* "Aot" */
#endif

/* AOT section type ids, mirrored from aot container layout. */
enum {
    LH_SECTION_TYPE_TARGET_INFO = 0,
    LH_SECTION_TYPE_INIT_DATA = 1,
};

static void
le32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

/* Build an AOT container whose INIT_DATA section declares more than it
 * carries. The section body is taken verbatim from the fuzz payload so the
 * count/length fields it begins with are fuzzer-controlled. */
static std::vector<uint8_t>
build_aot_init_data(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> out;

    /* magic + version */
    le32(out, (uint32_t)AOT_MAGIC_NUMBER);
    /* version: carve from the first 4 bytes so the fuzzer can hit the
     * AOT_CURRENT_VERSION check; if it mismatches, load() returns cleanly. */
    uint32_t version = 0;
    if (size >= 4) {
        version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                  | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    }
    le32(out, version);

    const uint8_t *p = (size >= 4) ? data + 4 : data;
    size_t rem = (size >= 4) ? size - 4 : 0;

    /* TARGET_INFO section: id + size + (empty-ish) body. The loader's
     * target-info parser is lenient enough that a minimal body is fine; if it
     * rejects, load_from_sections bails before INIT_DATA, which is still a
     * valid traversal of the AOT path. */
    {
        uint32_t ti_body = 0;
        if (rem >= 1) {
            ti_body = p[0]; /* fuzzer owns target-info body length */
            p += 1;
            rem -= 1;
        }
        le32(out, (uint32_t)LH_SECTION_TYPE_TARGET_INFO);
        le32(out, ti_body);
        for (uint32_t i = 0; i < ti_body && rem > 0; i++) {
            out.push_back(*p++);
            rem--;
        }
    }

    /* INIT_DATA section: id + declared-size + body taken from the remaining
     * fuzz bytes. We deliberately let the declared section size be LARGER
     * than the bytes we actually append, so buf_end is derived from an
     * unvalidated size field, and the count/length LEB fields the body
     * begins with can push the reader off the real allocation. */
    {
        /* declared size: carve 2 bytes, NOT clamped to the real body length */
        uint32_t declared = 0;
        if (rem >= 2) {
            declared = (uint32_t)p[0] | ((uint32_t)p[1] << 8);
            p += 2;
            rem -= 2;
        }
        else {
            declared = (uint32_t)rem;
        }

        le32(out, (uint32_t)LH_SECTION_TYPE_INIT_DATA);
        le32(out, declared);

        /* append whatever real body bytes remain (may be fewer than declared) */
        while (rem > 0) {
            out.push_back(*p++);
            rem--;
        }
    }

    return out;
}

static void
run_c_api(const uint8_t *buf, size_t len)
{
    /* Route through the C-API loader: wasm_module_new_ex is a public entry
     * point not called by any accepted harness, and it reaches the same
     * load_from_sections / load_init_data_section region through
     * wasm_runtime_load_ex. */
    wasm_engine_t *engine = NULL;
    wasm_store_t *store = NULL;

    try {
        engine = wasm_engine_new();
        if (!engine)
            return;
        store = wasm_store_new(engine);
        if (!store) {
            wasm_engine_delete(engine);
            return;
        }

        wasm_byte_vec_t binary;
        memset(&binary, 0, sizeof(binary));
        wasm_byte_vec_new_uninitialized(&binary, len);
        if (binary.data && len > 0)
            memcpy(binary.data, buf, len);

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";

        wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);
        if (module) {
            wasm_module_delete(module);
        }

        wasm_byte_vec_delete(&binary);
    }
    catch (...) {
        /* mirror the project's own exception discipline */
    }

    if (store)
        wasm_store_delete(store);
    if (engine)
        wasm_engine_delete(engine);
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

    /*
     * ANCHOR: feed the raw fuzz bytes (same byte-to-API mapping as the
     * reference harness — no prefix, no re-encoding) into the C-API loader.
     * The recorded PoC is a WASM bytecode module; get_package_type inside
     * wasm_runtime_load_ex routes it to the interpreter loader exactly as the
     * reference harness's wasm_runtime_load would, so the PoC still reaches
     * bh_leb_read. The new element is the entry point (wasm_module_new_ex /
     * wasm_engine_new / wasm_store_new), which no accepted harness uses.
     */
    run_c_api(data, size);

    /*
     * EXPLORE (H5): build an AOT container whose INIT_DATA section over-declares
     * its size and whose body-leading count/length LEB fields are owned by the
     * fuzzer. Drive it through the AOT loader path. This exercises
     * load_init_data_section against a size-derived buf_end that may exceed the
     * real allocation — the sibling of the code-size assumption in the
     * interpreter path. We use the plain runtime loader here so the two routes
     * differ in both entry point and dialect.
     */
    {
        std::vector<uint8_t> aot = build_aot_init_data(data, size);
        if (aot.size() >= 4 && aot.size() <= (size_t)UINT32_MAX) {
            try {
                WASMModuleCommon *m = wasm_runtime_load(
                    aot.data(), (uint32)aot.size(), NULL, 0);
                if (m)
                    wasm_runtime_unload(m);
            }
            catch (...) {
            }
        }
    }

    return 0;
}