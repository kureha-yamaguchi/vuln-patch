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

/*
 * H3 harness: drive the fuzz bytes into the AOT (and bytecode) section
 * loaders through wasm_runtime_load_from_sections(), where every section
 * body is an exactly-sized heap allocation. Any LEB / field read that runs
 * one byte past a section body therefore lands outside its allocation and
 * is visible to ASan. Afterwards, the anchor call wasm_runtime_load() is
 * made with the raw bytes exactly as the reference harness does.
 */

static bool g_inited = false;

struct SecList {
    std::vector<wasm_section_t *> nodes;
    wasm_section_t *head = nullptr;
    wasm_section_t *tail = nullptr;

    void add(int type, const uint8_t *body, uint32_t len)
    {
        wasm_section_t *s = (wasm_section_t *)calloc(1, sizeof(wasm_section_t));
        if (!s)
            return;
        /* exact-size body: the end of the section is the end of the block */
        uint8_t *b = (uint8_t *)malloc(len ? len : 1);
        if (!b) {
            free(s);
            return;
        }
        if (len)
            memcpy(b, body, len);
        s->next = nullptr;
        s->section_type = type;
        s->section_body = b;
        s->section_body_size = len;
        if (!head)
            head = s;
        else
            tail->next = s;
        tail = s;
        nodes.push_back(s);
    }

    void release()
    {
        for (wasm_section_t *s : nodes) {
            free(s->section_body);
            free(s);
        }
        nodes.clear();
        head = tail = nullptr;
    }
};

/* order rank for wasm section ids (custom = 0 is allowed anywhere) */
static int wasm_rank(uint8_t id)
{
    switch (id) {
        case 1: return 1;   /* type */
        case 2: return 2;   /* import */
        case 3: return 3;   /* function */
        case 4: return 4;   /* table */
        case 5: return 5;   /* memory */
        case 6: return 6;   /* global */
        case 7: return 7;   /* export */
        case 8: return 8;   /* start */
        case 9: return 9;   /* element */
        case 12: return 10; /* datacount */
        case 10: return 11; /* code */
        case 11: return 12; /* data */
        default: return -1;
    }
}

/* Split a wasm binary into per-section exact heap buffers. */
static void build_wasm_sections(const uint8_t *data, size_t size, SecList &out)
{
    if (size < 8 || memcmp(data, "\0asm", 4) != 0)
        return;
    size_t p = 8;
    int last_rank = 0;
    while (p < size) {
        uint8_t id = data[p++];
        uint32_t len = 0, shift = 0;
        bool ok = false;
        for (int i = 0; i < 5 && p < size; i++) {
            uint8_t b = data[p++];
            len |= (uint32_t)(b & 0x7f) << shift;
            shift += 7;
            if (!(b & 0x80)) {
                ok = true;
                break;
            }
        }
        if (!ok)
            break;
        if ((size_t)len > size - p)
            break;
        if (id == 0) {
            out.add(0, data + p, len);
        }
        else {
            int r = wasm_rank(id);
            if (r > last_rank) {
                out.add(id, data + p, len);
                last_rank = r;
            }
        }
        p += len;
    }
}

/* AOT section list: TARGET_INFO, INIT_DATA, optional CUSTOM, cut from data. */
static void build_aot_sections(const uint8_t *data, size_t size, SecList &out)
{
    if (size < 3)
        return;
    uint32_t sel = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    size_t len0 = sel % (size + 1);
    out.add(0 /* AOT_SECTION_TYPE_TARGET_INFO */, data, (uint32_t)len0);
    size_t rest = size - len0;
    if (rest == 0)
        return;
    size_t len1 = rest;
    size_t len2 = 0;
    if (data[2] & 1) {
        len1 = rest / 2;
        len2 = rest - len1;
    }
    out.add(1 /* AOT_SECTION_TYPE_INIT_DATA */, data + len0, (uint32_t)len1);
    if (len2)
        out.add(100 /* AOT_SECTION_TYPE_CUSTOM */, data + len0 + len1,
                (uint32_t)len2);
}

/* AOT file container: magic + version + one section ending at buffer end. */
static void try_aot_file(const uint8_t *data, size_t size)
{
    if (size < 2 || size > (1u << 20))
        return;
    uint32_t version = 3 + (data[0] & 1);
    uint32_t sec_type = (data[1] & 1) ? 100u : 0u;
    size_t total = 4 + 4 + 4 + 4 + size;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return;
    uint32_t magic = 0x746f6100; /* "\0aot" */
    uint32_t ssz = (uint32_t)size;
    memcpy(buf, &magic, 4);
    memcpy(buf + 4, &version, 4);
    memcpy(buf + 8, &sec_type, 4);
    memcpy(buf + 12, &ssz, 4);
    memcpy(buf + 16, data, size);
    char err[128] = { 0 };
    wasm_module_t m = wasm_runtime_load(buf, (uint32_t)total, err, sizeof(err));
    if (m)
        wasm_runtime_unload(m);
    free(buf);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }
    if (Size == 0 || Size > (1u << 22))
        return 0;

    char err[128];

    /* Route 1: bytecode section list via the sections entry point. */
    {
        SecList wl;
        build_wasm_sections(Data, Size, wl);
        if (wl.head) {
            memset(err, 0, sizeof(err));
            wasm_module_t m = wasm_runtime_load_from_sections(
                wl.head, false, err, sizeof(err));
            if (m)
                wasm_runtime_unload(m);
        }
        wl.release();
    }

    /* Route 2: AOT section list (TARGET_INFO first) via sections entry. */
    {
        SecList al;
        build_aot_sections(Data, Size, al);
        if (al.head) {
            memset(err, 0, sizeof(err));
            wasm_module_t m = wasm_runtime_load_from_sections(
                al.head, true, err, sizeof(err));
            if (m)
                wasm_runtime_unload(m);
        }
        al.release();
    }

    /* Route 3: AOT file container built around the fuzz bytes. */
    try_aot_file(Data, Size);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    {
        std::vector<uint8_t> myData(Data, Data + Size);
        memset(err, 0, sizeof(err));
        wasm_module_t module = wasm_runtime_load((uint8_t *)myData.data(),
                                                 (uint32_t)Size, err,
                                                 sizeof(err));
        if (module)
            wasm_runtime_unload(module);
    }

    return 0;
}