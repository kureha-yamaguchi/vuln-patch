#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/* AOT container constants (from aot_loader.c / aot headers) */
#define AOT_MAGIC_NUMBER 0x746f6100 /* "\0aot" little-endian */
#define AOT_CURRENT_VERSION 4

/* AOT section types */
#define AOT_SECTION_TYPE_TARGET_INFO 0
#define AOT_SECTION_TYPE_INIT_DATA 1
#define AOT_SECTION_TYPE_TEXT 2
#define AOT_SECTION_TYPE_FUNCTION 3

static void
put_u32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Initialize runtime once, same as reference harness does per-call but
       cheaper to do once. */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* ---- Route 1: ANCHOR ----
       Feed the PoC bytes to wasm_runtime_load exactly as the reference
       harness does (raw (data,size), no prefix, no re-encoding). This
       re-drives the WASM-bytecode interpreter path and keeps the recorded
       PoC a valid seed. */
    {
        std::vector<uint8_t> myData(data, data + size);
        wasm_module_t module =
            wasm_runtime_load((uint8_t *)myData.data(), (uint32)size, nullptr, 0);
        if (module) {
            wasm_runtime_unload(module);
        }
    }

    /* ---- Route 2: EXPLORE (H4) ----
       Build an AOT container in the harness so the loader takes the AOT
       branch (wasm_runtime_load_ex -> aot_load_from_aot_file -> load ->
       load_from_sections -> load_function_section). We emit a valid magic
       and version, a minimal TARGET_INFO section header, then a FUNCTION
       section whose declared section_body_size is carved from the fuzz
       bytes (NOT clamped) so the loader can trust a size larger than the
       real buffer and over-read LEB fields inside load_function_section.

       The AOT section-list format produced by create_sections is:
         for each section:
           u32 section_type
           u32 section_size
           <section body bytes>
       (see create_sections / destroy_sections in aot_loader.c).
       We splice the fuzzer-owned bytes into the FUNCTION section body and
       let an explicitly-carved size field claim they extend further. */
    if (size >= 8) {
        std::vector<uint8_t> aot;

        /* magic + version */
        put_u32(aot, AOT_MAGIC_NUMBER);
        put_u32(aot, AOT_CURRENT_VERSION);

        /* --- TARGET_INFO section (must come first) --- */
        /* Carve a small target-info body length from the first fuzz byte so
           the fuzzer can vary it, but keep a sane minimal body so the
           section order check passes and we actually reach FUNCTION. We
           emit an empty/short body; load_target_info_section will likely
           reject malformed bodies, but even reaching it exercises the AOT
           route, and a well-formed-enough body lets us get to FUNCTION. */
        {
            /* Build a plausibly minimal target info body from fuzz bytes. */
            uint32_t ti_body_len = (uint32_t)(data[0] & 0x1f);
            if (ti_body_len > size)
                ti_body_len = (uint32_t)size;
            put_u32(aot, AOT_SECTION_TYPE_TARGET_INFO);
            put_u32(aot, ti_body_len);
            for (uint32_t i = 0; i < ti_body_len; i++)
                aot.push_back(data[i % size]);
        }

        /* --- FUNCTION section with an over-declared body size --- */
        {
            /* Carve the declared FUNCTION section body size directly from
               fuzz bytes: this is the controlling field. Do NOT clamp it to
               the real remaining length — that over-declaration is exactly
               the assumption this site makes (buf_end = body + size). */
            size_t off = (size >= 4) ? 4 : 0;
            uint32_t declared_size =
                (uint32_t)data[off % size]
                | ((uint32_t)data[(off + 1) % size] << 8)
                | ((uint32_t)data[(off + 2) % size] << 16)
                | ((uint32_t)data[(off + 3) % size] << 24);

            /* The actual bytes we place in the body are the fuzzer payload
               (remainder of the input). Their count is independent of
               declared_size; when declared_size > real bytes, the loader's
               buf_end points past the real allocation. */
            size_t payload_off = (size >= 8) ? 8 : 0;
            size_t payload_len = size - payload_off;

            put_u32(aot, AOT_SECTION_TYPE_FUNCTION);
            put_u32(aot, declared_size);
            for (size_t i = 0; i < payload_len; i++)
                aot.push_back(data[payload_off + i]);
        }

        /* Drive the crafted AOT container through the public loader. The AOT
           branch is selected by get_package_type via the magic bytes we
           emitted. wasm_runtime_load (via wasm_runtime_load_ex) requires
           size >= 4, which holds. */
        {
            std::vector<uint8_t> aotCopy(aot);
            wasm_module_t amodule =
                wasm_runtime_load((uint8_t *)aotCopy.data(),
                                  (uint32)aotCopy.size(), nullptr, 0);
            if (amodule) {
                wasm_runtime_unload(amodule);
            }
        }
    }

    return 0;
}