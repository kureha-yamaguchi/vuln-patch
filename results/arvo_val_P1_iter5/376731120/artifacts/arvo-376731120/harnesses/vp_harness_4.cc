#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include "wasm_c_api.h"

#include <cstdint>
#include <cstddef>

using namespace std;

/* AOT magic / version. aot_loader.c's load() checks these against
 * AOT_MAGIC_NUMBER and AOT_CURRENT_VERSION. The magic is the ASCII "\0aot"
 * little-endian word used by get_package_type(); we let the fuzzer own the
 * version bytes so it can also hit the version-reject path, but default to
 * a plausible value so the loader proceeds into create_sections -> load_from
 * _sections where the section-body boundary readers run. */
static const uint8_t AOT_MAGIC[4] = { 0x00, 0x61, 0x6f, 0x74 }; /* "\0aot" */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* one-time runtime init */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* We need at least a few control bytes to carve fields. */
    if (size < 8)
        return 0;

    /*
     * Carve controlling fields from the fuzz input:
     *   byte[0..3] : version word (let the fuzzer drive it; bias toward the
     *                real current version by XOR-free passthrough so mutations
     *                can both pass and fail the version gate)
     *   remainder  : AOT section stream payload
     *
     * The AOT container we hand to the loader is:
     *   [4 bytes magic]["AOT_CURRENT_VERSION or fuzzed version"][payload...]
     *
     * The payload is the fuzzer-controlled section stream. By letting the
     * payload end exactly where a section-body LEB/field read expects its
     * last byte, we drive load_from_sections' buf..buf_end readers (which
     * share bh_leb_read's '+1 > buf_end' boundary) to the same off-by-one.
     */

    const uint8_t *version_src = data;
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Build the AOT container in-harness. Reserve magic(4) + version(4). */
    std::vector<uint8_t> buf;
    buf.reserve(8 + payload_len);

    /* magic */
    buf.insert(buf.end(), AOT_MAGIC, AOT_MAGIC + 4);

    /* version: take the 4 fuzz bytes verbatim so mutations can satisfy the
     * AOT_CURRENT_VERSION gate (and thus reach load_from_sections) or fail it
     * (exercising the reject path). We do NOT clamp this field. */
    buf.insert(buf.end(), version_src, version_src + 4);

    /* section stream: raw fuzz payload, so the fuzzer controls section_type,
     * section_body_size (LEB), and the body bytes. This is where the
     * boundary-ending fields live. */
    buf.insert(buf.end(), payload, payload + payload_len);

    /*
     * Drive through the wasm C-API loader entry (wasm_module_new_ex) — a
     * distinct public route from wasm_runtime_load used by the accepted
     * harnesses. Internally this funnels into wasm_runtime_load_ex ->
     * aot_load_from_aot_file -> load -> load_from_sections for AOT magic.
     */
    wasm_engine_t *engine = wasm_engine_new();
    if (!engine)
        return 0;

    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        return 0;
    }

    /* wasm_byte_vec: the C-API copies/owns this binary buffer. */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, buf.size());
    if (binary.data && binary.size == buf.size()) {
        memcpy(binary.data, buf.data(), buf.size());

        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        /* Exercise the freeable path: the AOT loader sets is_binary_freeable
         * differently here than the wasm_runtime_load default, so section
         * bodies may alias the input buffer directly — making the exact
         * buf_end boundary the one bh_leb_read-style helpers test against. */
        args.wasm_binary_freeable = true;
        args.no_resolve = false;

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