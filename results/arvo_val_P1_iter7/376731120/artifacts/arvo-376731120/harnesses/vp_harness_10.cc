#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

/* Public-ish loader entry point (interpreter section-list route). */
extern "C" WASMModule *
wasm_loader_load_from_sections(WASMSection *section_list, char *error_buf,
                               uint32 error_buf_size);

extern "C" void
wasm_loader_unload(WASMModule *module);

/*
 * WASMSection layout (core/iwasm/interpreter/wasm_loader.h). We only touch the
 * members we can see used by load_from_sections:
 *   next, section_type, section_body, section_body_size
 * The struct is declared by the included headers; we use it by name.
 */

static bool g_inited = false;

/* Read a wasm module buffer and split it into an honest WASMSection list.
 * Every node's section_body points inside owned storage, and section_body_size
 * is exactly the real length — so any overread that happens is the library's,
 * not ours. The CONTENTS (e.g. a code section with a truncated function body)
 * are fully fuzzer-controlled, which is what drives the code_size wrap. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* Need at least the 8-byte wasm header. */
    if (size < 8 || size > (1u << 20))
        return 0;

    /* The PoC begins with the standard wasm magic+version header followed by
     * section bytes. We keep the reference harness's bytes-to-API mapping for
     * the module content, but instead of handing the whole file to
     * wasm_runtime_load, we parse the section framing ourselves and feed the
     * interpreter's section-list entry point. The magic/version is consumed
     * here (the section-list API expects sections, not the file header). */
    const uint8_t *p = data;
    const uint8_t *end = data + size;

    /* Verify + skip wasm header "\0asm" + version 01 00 00 00. We emit the
     * fixed header bytes expectation so the fuzzer stays inside the dialect. */
    static const uint8_t kMagic[4] = { 0x00, 0x61, 0x73, 0x6d };
    if (memcmp(p, kMagic, 4) != 0)
        return 0;
    p += 4;
    /* version (4 bytes) — don't require an exact value, just consume it. */
    p += 4;

    /* Storage that must outlive the load call. We copy each section body into
     * its own owned vector so section_body/section_body_size are consistent. */
    std::vector<std::vector<uint8_t>> bodies;
    bodies.reserve(16);

    struct SecDesc {
        uint8_t type;
        size_t body_index;
    };
    std::vector<SecDesc> descs;
    descs.reserve(16);

    /* Walk the section stream: [id:u8][size:uleb][body:size]. We parse the
     * LEB size ourselves purely to carve honest bodies; we do NOT trust a
     * size beyond the buffer — we clamp the body copy to what is actually
     * present, keeping section_body_size == real copied length. */
    while (p < end) {
        uint8_t sec_id = *p++;
        if (p >= end)
            break;

        /* read uleb32 section size */
        uint64_t sec_size = 0;
        uint32_t shift = 0;
        bool leb_ok = false;
        while (p < end && shift < 35) {
            uint8_t b = *p++;
            sec_size |= (uint64_t)(b & 0x7f) << shift;
            shift += 7;
            if ((b & 0x80) == 0) {
                leb_ok = true;
                break;
            }
        }
        if (!leb_ok)
            break;

        size_t avail = (size_t)(end - p);
        /* Honest copy: section body is whatever bytes are actually present,
         * capped at the declared size. This deliberately allows a declared
         * section size that is consistent with a truncated body stream, so
         * that an inner structure (function body size LEB) can still claim
         * more than the section holds — the library's trust bug, not ours. */
        size_t copy_len = (sec_size < avail) ? (size_t)sec_size : avail;

        bodies.emplace_back(p, p + copy_len);
        descs.push_back(SecDesc{ sec_id, bodies.size() - 1 });

        p += copy_len;

        if (descs.size() >= 64)
            break;
    }

    if (descs.empty())
        return 0;

    /* Build the WASMSection linked list. All memory is stack/heap owned by us
     * and freed after the load returns; the library does not take ownership of
     * these nodes (wasm_loader_load_from_sections copies what it needs). */
    std::vector<WASMSection> nodes(descs.size());
    memset(nodes.data(), 0, nodes.size() * sizeof(WASMSection));

    for (size_t i = 0; i < descs.size(); i++) {
        WASMSection *s = &nodes[i];
        s->section_type = (int32)descs[i].type;
        std::vector<uint8_t> &body = bodies[descs[i].body_index];
        s->section_body = body.empty() ? nullptr : body.data();
        s->section_body_size = (uint32)body.size();
        s->next = (i + 1 < descs.size()) ? &nodes[i + 1] : nullptr;
    }

    char error_buf[128];
    error_buf[0] = '\0';

    /* NEW ROUTE: interpreter pre-split section-list entry point. This reaches
     * load_from_sections -> load_function_section -> wasm_loader_prepare_bytecode
     * -> read_leb -> bh_leb_read along a path no accepted harness exercises
     * (none call wasm_loader_load_from_sections). The function-body size LEB
     * inside the (honestly-sized) code section body is fuzzer-controlled, so a
     * declared body length larger than the remaining section bytes drives the
     * same code_size trust bug through this sibling caller. */
    WASMModule *module =
        wasm_loader_load_from_sections(&nodes[0], error_buf, sizeof(error_buf));

    if (module) {
        wasm_loader_unload(module);
    }

    /* bodies / nodes freed on scope exit; the loader kept no pointers to them. */
    return 0;
}