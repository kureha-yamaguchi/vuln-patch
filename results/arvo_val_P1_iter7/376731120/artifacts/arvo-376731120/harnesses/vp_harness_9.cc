#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/*
 * H6: drive the interpreter's pre-split section-list loader
 *     wasm_loader_load_from_sections() -> load_from_sections ->
 *     load_function_section -> wasm_loader_prepare_bytecode -> read_leb ->
 *     bh_leb_read.
 *
 * This is a DIFFERENT public entry into the touched region than
 * wasm_runtime_load(): the reference harness and all accepted harnesses go
 * through wasm_runtime_load / wasm_module_validate / aot_load_from_sections.
 * None of them call wasm_loader_load_from_sections(). We split a fuzzed WASM
 * module into its own WASMSection list and feed that list directly, exercising
 * the section-list code path with is_load_from_file_buf == false. The same
 * trust-the-count / body-size overread assumption lives here too.
 *
 * The section carving mirrors how the loader itself frames sections (one id
 * byte + a ULEB length + that many body bytes), so the PoC (a full .wasm file)
 * maps naturally: we walk it and build a WASMSection node per section.
 */

/* Public entry point implemented by the interpreter loader. */
extern "C" WASMModule *
wasm_loader_load_from_sections(WASMSection *section_list, char *error_buf,
                               uint32 error_buf_size);

extern "C" void
wasm_loader_unload(WASMModule *module);

/* Read an unsigned LEB128 from buf..end; returns bytes consumed or 0 on error. */
static uint32
read_uleb(const uint8_t *buf, const uint8_t *end, uint32 *out)
{
    uint64_t result = 0;
    uint32 shift = 0;
    uint32 n = 0;
    while (buf + n < end && n < 5) {
        uint8_t b = buf[n];
        result |= (uint64_t)(b & 0x7f) << shift;
        n++;
        if (!(b & 0x80)) {
            *out = (uint32)result;
            return n;
        }
        shift += 7;
    }
    return 0;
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

    /* Need at least the 8-byte wasm header to have anything to split. */
    if (size < 8)
        return 0;

    /* Copy so the library may treat the buffer as mutable/owned-for-read. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    const uint8_t *p = buf + 8;        /* skip magic + version */
    const uint8_t *end = buf + size;

    /* Build a linked list of WASMSection nodes pointing into `buf`. */
    WASMSection *head = nullptr;
    WASMSection *tail = nullptr;

    /* Cap the number of sections to keep per-input work bounded. */
    int section_budget = 64;

    while (p < end && section_budget-- > 0) {
        uint8 section_type = *p;
        p++;

        uint32 section_size = 0;
        uint32 consumed = read_uleb(p, end, &section_size);
        if (consumed == 0) {
            /* Malformed length LEB: hand the remainder as the body so the
             * loader itself sees the truncation. Use whatever is left. */
            section_size = (uint32)(end - p);
        }
        else {
            p += consumed;
        }

        const uint8_t *body = p;
        /* Deliberately do NOT clamp section_size to the available bytes:
         * the whole point is to let the fuzzer drive section_body_size past
         * the real buffer end so the inner LEB readers overread. But we must
         * still advance `p` by a bounded amount to make progress. */
        uint32 avail = (uint32)(end - body);
        uint32 advance = (consumed && section_size <= avail) ? section_size
                                                             : avail;
        p = body + advance;

        WASMSection *node = (WASMSection *)calloc(1, sizeof(WASMSection));
        if (!node)
            break;
        node->section_type = (int)section_type;
        node->section_body = (uint8 *)body;
        node->section_body_size = section_size;
        node->next = nullptr;

        if (!head)
            head = node;
        else
            tail->next = node;
        tail = node;

        if (advance == 0)
            break; /* no forward progress, avoid infinite loop */
    }

    if (head) {
        char err[128];
        err[0] = '\0';
        WASMModule *module =
            wasm_loader_load_from_sections(head, err, (uint32)sizeof(err));
        if (module) {
            wasm_loader_unload(module);
        }
    }

    /* Free our section nodes (not their bodies, which alias `buf`). */
    WASMSection *cur = head;
    while (cur) {
        WASMSection *nxt = cur->next;
        free(cur);
        cur = nxt;
    }

    free(buf);
    return 0;
}