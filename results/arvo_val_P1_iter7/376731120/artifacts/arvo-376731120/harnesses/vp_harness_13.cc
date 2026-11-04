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

/* wasm C-API surface we drive. Declared in wasm_c_api.h which is reachable
 * through the project include path; we forward declare the few we call to be
 * safe about exact prototypes seen in the material. */
#include "wasm_c_api.h"

using namespace std;

/* Minimal LEB reader for the oracle only (NOT the library's parser): used
 * purely to reason about what the module *claims*, so we can compare against
 * what the library *accepts*. This never touches library memory. */
static bool
oracle_read_u32_leb(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out)
{
    uint32_t result = 0;
    uint32_t shift = 0;
    size_t p = *pos;
    for (int i = 0; i < 5; i++) {
        if (p >= len)
            return false;
        uint8_t byte = buf[p++];
        result |= ((uint32_t)(byte & 0x7f)) << shift;
        shift += 7;
        if ((byte & 0x80) == 0) {
            *pos = p;
            *out = result;
            return true;
        }
    }
    return false;
}

/* Walk the top-level section framing and find the code section (id 10).
 * Returns true if we found a code section whose declared payload END (as given
 * by its section-size LEB) runs PAST the end of the supplied buffer. That is
 * precisely the shape that lets func->code_size wrap. */
static bool
oracle_code_section_overruns(const uint8_t *buf, size_t len)
{
    /* magic(4) + version(4) */
    if (len < 8)
        return false;
    static const uint8_t kMagic[4] = { 0x00, 0x61, 0x73, 0x6d };
    if (memcmp(buf, kMagic, 4) != 0)
        return false;

    size_t pos = 8;
    while (pos < len) {
        uint8_t sec_id = buf[pos++];
        uint32_t sec_size = 0;
        size_t size_leb_start = pos;
        if (!oracle_read_u32_leb(buf, len, &pos, &sec_size)) {
            /* truncated section size LEB -> nothing conclusive */
            return false;
        }
        size_t payload_start = pos;
        /* Does this section's declared payload extend beyond the buffer? */
        bool overruns =
            (payload_start + (size_t)sec_size < payload_start) /* overflow */
            || (payload_start + (size_t)sec_size > len);

        if (sec_id == 10 /* code section */) {
            if (overruns) {
                /* Code section claims more bytes than the module provides. */
                return true;
            }
        }

        if (overruns) {
            /* Can't safely advance; stop scanning. */
            return false;
        }
        pos = payload_start + (size_t)sec_size;
        (void)size_leb_start;
    }
    return false;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* One-time engine init via the C-API (distinct route: engine/store +
     * wasm_module_new_ex instead of wasm_runtime_load). */
    static wasm_engine_t *engine = nullptr;
    if (!engine) {
        engine = wasm_engine_new();
        if (!engine)
            return 0;
    }

    wasm_store_t *store = wasm_store_new(engine);
    if (!store)
        return 0;

    /* The C-API wants its own copy of the binary in a wasm_byte_vec_t.
     * We give it the fuzz bytes verbatim (anchor: same bytes-to-API mapping
     * as the reference harness, no re-encoding). */
    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, size);
    if (!binary.data) {
        wasm_store_delete(store);
        return 0;
    }
    memcpy(binary.data, data, size);

    /* Carve the controlling branch selector from the fuzz input itself:
     * wasm_binary_freeable flips is_load_from_file_buf inside
     * wasm_runtime_load_ex, changing which bounds pointer the parser trusts.
     * Give the fuzzer the whole range (do not clamp to a "safe" value). */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = (data[0] & 0x01) ? true : false;
#if WASM_ENABLE_MULTI_MODULE != 0
    /* leave multi-module defaults as zeroed */
#endif

    /* Oracle precomputation on the raw fuzz bytes: does the module declare a
     * code section running past EOF? A correct loader MUST reject such a
     * module (it cannot have valid function bodies). */
    bool claims_overrun = oracle_code_section_overruns(data, size);

    /* Drive the new route: C-API module construction with freeable arg. */
    wasm_module_t *module = wasm_module_new_ex(store, &binary, &args);

    if (module) {
        /* Library ACCEPTED the module. If the module's own code section
         * claimed bytes past the end of the supplied binary, then either the
         * loader read out of bounds (the root cause) or it silently trusted an
         * impossible size. Both violate a relation any correct implementation
         * must hold: an accepted module's code section cannot extend past the
         * provided binary. Report it. */
        if (claims_overrun) {
            fprintf(stderr,
                    "[oracle:code_section_overrun] loader accepted a module "
                    "whose code section declares bytes past end-of-binary "
                    "(size=%zu, freeable=%d)\n",
                    size, (int)args.wasm_binary_freeable);
            std::abort();
        }
        wasm_module_delete(module);
    }

    /* binary ownership: wasm_module_new_ex copies as needed; we created the
     * vec and must release what we own. */
    wasm_byte_vec_delete(&binary);
    wasm_store_delete(store);

    return 0;
}