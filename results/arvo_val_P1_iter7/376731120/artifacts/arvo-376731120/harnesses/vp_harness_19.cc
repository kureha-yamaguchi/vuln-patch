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

/* AOT magic/version constants from the AOT loader. Mirror them locally so the
 * harness can splice a proper AOT header; the library's own load() rechecks
 * these exact values before dispatching into create_sections/load_from_sections.
 */
#ifndef AOT_MAGIC_NUMBER
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#endif

/* We cannot safely guess AOT_CURRENT_VERSION; let the fuzzer provide the
 * version word from its own bytes. The loader rejects a wrong version early,
 * but mutation can still discover the right value, and once it does the whole
 * create_sections / load_from_sections path (H4) is driven. We put the known
 * magic word up front so every input starts inside the AOT dialect and the
 * loader always takes the AOT branch in wasm_runtime_load_ex. */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* init runtime environment once */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size < 8)
        return 0;

    /* Build an AOT container in the harness:
     *   bytes [0..3]  : fixed AOT magic number (forces the AOT branch)
     *   bytes [4..7]  : version word, carved from the fuzz input (unclamped)
     *   bytes [8..]   : raw section-list payload owned entirely by the fuzzer
     *                   (section type / size / body -> create_sections ->
     *                    load_from_sections -> load_function_section /
     *                    load_init_data_section with counts vs body sizes).
     */
    std::vector<uint8_t> mutable_buf;
    mutable_buf.reserve(size + 8);

    /* magic */
    uint32_t magic = (uint32_t)AOT_MAGIC_NUMBER;
    mutable_buf.push_back((uint8_t)(magic & 0xff));
    mutable_buf.push_back((uint8_t)((magic >> 8) & 0xff));
    mutable_buf.push_back((uint8_t)((magic >> 16) & 0xff));
    mutable_buf.push_back((uint8_t)((magic >> 24) & 0xff));

    /* version carved from fuzz bytes 0..3 (give the fuzzer the whole range) */
    mutable_buf.push_back(data[0]);
    mutable_buf.push_back(data[1]);
    mutable_buf.push_back(data[2]);
    mutable_buf.push_back(data[3]);

    /* remaining fuzz bytes become the AOT section-list payload verbatim */
    mutable_buf.insert(mutable_buf.end(), data + 4, data + size);

    /* Drive the AOT route-in via a different public entry configuration than
     * the reference harness: wasm_runtime_load_ex with explicit LoadArgs and
     * wasm_binary_freeable = true (flips is_load_from_file_buf inside
     * load_from_sections, exercising the alternate bounds path for H4). */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = true;

    char error_buf[128];
    error_buf[0] = '\0';

    WASMModuleCommon *module = wasm_runtime_load_ex(
        (uint8_t *)mutable_buf.data(), (uint32_t)mutable_buf.size(), &args,
        error_buf, sizeof(error_buf));

    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}