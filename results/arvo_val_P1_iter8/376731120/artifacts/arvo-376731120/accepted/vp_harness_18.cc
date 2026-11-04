#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

using namespace std;

/* Decode an unsigned LEB128 (u32) the way the wasm container does; returns
 * false if it runs off the end or is too long. */
static bool
harness_read_u32_leb(const uint8_t *p, const uint8_t *end, uint32_t *out,
                     size_t *len)
{
    uint64_t result = 0;
    uint32_t shift = 0;
    size_t n = 0;
    while (true) {
        if (p + n >= end || n >= 5)
            return false;
        uint8_t b = p[n++];
        result |= ((uint64_t)(b & 0x7f)) << shift;
        shift += 7;
        if (!(b & 0x80))
            break;
    }
    *out = (uint32_t)result;
    *len = n;
    return true;
}

static void
emit_u32_leb(std::vector<uint8_t> &v, uint32_t x)
{
    do {
        uint8_t b = x & 0x7f;
        x >>= 7;
        if (x)
            b |= 0x80;
        v.push_back(b);
    } while (x);
}

/* Route 1 (new): split the wasm binary into sections ourselves and feed them
 * through wasm_runtime_load_from_sections -> wasm_loader_load_from_sections
 * -> load_from_sections. Each body is its own exact-size heap allocation, so
 * any LEB read that trusts a length field past the real body end is caught. */
static void
drive_section_list(const uint8_t *data, size_t size)
{
    if (size < 8)
        return;
    static const uint8_t magic[4] = { 0x00, 0x61, 0x73, 0x6d };
    if (memcmp(data, magic, 4) != 0)
        return;

    const uint8_t *p = data + 8;
    const uint8_t *end = data + size;
    std::vector<wasm_section_t *> nodes;
    std::vector<uint8_t *> bodies;

    while (p < end && nodes.size() < 64) {
        uint8_t id = *p++;
        uint32_t declared = 0;
        size_t llen = 0;
        if (!harness_read_u32_leb(p, end, &declared, &llen))
            break;
        p += llen;
        size_t remain = (size_t)(end - p);
        /* Honest body: the allocation is exactly what the input contains,
         * even when the declared size claims more. */
        size_t actual = declared <= remain ? declared : remain;
        uint8_t *body = (uint8_t *)malloc(actual ? actual : 1);
        if (!body)
            break;
        if (actual)
            memcpy(body, p, actual);
        wasm_section_t *s = (wasm_section_t *)calloc(1, sizeof(wasm_section_t));
        if (!s) {
            free(body);
            break;
        }
        s->section_type = id;
        s->section_body = body;
        s->section_body_size = (uint32_t)actual;
        if (!nodes.empty())
            nodes.back()->next = s;
        nodes.push_back(s);
        bodies.push_back(body);
        p += actual;
    }

    if (!nodes.empty()) {
        char err[128] = { 0 };
        wasm_module_t m = NULL;
        try {
            m = wasm_runtime_load_from_sections(nodes[0], false, err,
                                                sizeof(err));
        }
        catch (...) {
            m = NULL;
        }
        if (m)
            wasm_runtime_unload(m);
    }

    for (size_t i = 0; i < nodes.size(); i++)
        free(nodes[i]);
    for (size_t i = 0; i < bodies.size(); i++)
        free(bodies[i]);
}

/* Route 2 (H2): wrap fuzz bytes as a single section whose declared size is
 * fuzzer-controlled (full uint32 range) and may exceed the bytes present. */
static void
drive_oversized_section(const uint8_t *data, size_t size)
{
    if (size < 5)
        return;
    uint8_t id = data[0];
    uint32_t declared;
    memcpy(&declared, data + 1, 4);
    std::vector<uint8_t> mod;
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    mod.insert(mod.end(), hdr, hdr + 8);
    mod.push_back(id);
    emit_u32_leb(mod, declared);
    size_t tail = size - 5;
    if (tail > 4096)
        tail = 4096;
    mod.insert(mod.end(), data + 5, data + 5 + tail);

    char err[128] = { 0 };
    wasm_module_t m = NULL;
    try {
        m = wasm_runtime_load(mod.data(), (uint32_t)mod.size(), err,
                              sizeof(err));
    }
    catch (...) {
        m = NULL;
    }
    if (m)
        wasm_runtime_unload(m);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }
    if (Size > 0x1000000)
        return 0;

    /* New route first: same bytes, split into per-section heap buffers. */
    drive_section_list(Data, Size);

    /* Anchored call, same byte mapping as the reference harness. */
    {
        std::vector<uint8_t> myData(Data, Data + Size);
        char err[128] = { 0 };
        wasm_module_t module = NULL;
        try {
            module = wasm_runtime_load((uint8_t *)myData.data(),
                                       (uint32_t)Size, err, sizeof(err));
        }
        catch (...) {
            module = NULL;
        }
        if (module)
            wasm_runtime_unload(module);
    }

    /* Section-header phase: oversized declared section size. */
    drive_oversized_section(Data, Size);

    return 0;
}