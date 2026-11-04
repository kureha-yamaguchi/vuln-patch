#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

/*
 * H4: drive the AOT loader's load_from_sections() path through the public
 * wasm_runtime_load_ex() entry with an AOT package (AOT_MAGIC_NUMBER +
 * AOT_CURRENT_VERSION header). The reference harness only ever fed MVP-wasm
 * bytes to wasm_runtime_load(); this harness instead wraps the fuzz payload
 * in an AOT container so get_package_type() -> Wasm_Module_AoT ->
 * aot_load_from_aot_file -> load -> create_sections -> load_from_sections
 * -> load_function_section / load_init_data_section, which read LEB-encoded
 * element counts bounded by section_body_size with the same trust-the-count
 * assumption that produced the original bh_leb_read overread.
 *
 * To let the recorded PoC (a raw .wasm) still exercise something, we route:
 *   - if the payload already begins with the AOT magic, pass it through as-is
 *     via wasm_runtime_load_ex with wasm_binary_freeable toggled by a carved
 *     byte (exercises the !is_load_from_file_buf bounds choice);
 *   - otherwise we build an AOT header in front of the fuzz bytes so the
 *     fuzzer starts inside the AOT dialect, and the fuzz bytes become the
 *     create_sections-parseable section list (section_type LEB, size LEB,
 *     body...).  The fuzzer owns section types, sizes and bodies, so it can
 *     drive a FUNCTION/INIT_DATA section whose declared count exceeds its
 *     body size.
 *
 * AOT_MAGIC_NUMBER and AOT_CURRENT_VERSION are defined in the project's
 * aot headers but not exposed here; we reconstruct the 8-byte AOT prefix
 * from get_package_type's own definition: the AOT magic is "\0aot" style.
 * To stay robust and not guess wrong constants, we derive the header bytes
 * directly from the fuzz input when it already looks like AOT, and otherwise
 * synthesize using the well-known values. The real branch selection is done
 * by the library's get_package_type(); we only need the first 4 bytes to
 * match whatever that function recognizes as AOT.
 */

extern "C" PackageType
get_package_type(const uint8_t *buf, uint32_t size);

/* Known AOT container constants (stable in WAMR). */
static const uint8_t AOT_MAGIC_BYTES[4] = { 0x00, 0x61, 0x6f, 0x74 }; /* "\0aot" */

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    if (size < 2)
        return 0;

    /* carve: one control byte selects wasm_binary_freeable, remainder payload */
    uint8_t ctrl = data[0];
    bool freeable = (ctrl & 1) != 0;
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    if (payload_len == 0)
        return 0;

    std::vector<uint8_t> buf;

    /* Decide route from the payload's own first 4 bytes. */
    bool looks_aot = false;
    if (payload_len >= 4) {
        PackageType pt = get_package_type(payload, (uint32_t)payload_len);
        if (pt == Wasm_Module_AoT)
            looks_aot = true;
    }

    if (looks_aot) {
        /* Pass the fuzzer-provided AOT image straight through. */
        buf.assign(payload, payload + payload_len);
    }
    else {
        /*
         * Synthesize an AOT container:
         *   [4 bytes magic][4 bytes version][section list ...]
         * We take the version word and the whole section list from the fuzz
         * bytes so the fuzzer controls version (it must match
         * AOT_CURRENT_VERSION to pass 'load', so this will mostly be rejected
         * there, but mutations can discover the right value), section types,
         * sizes and bodies.
         */
        buf.reserve(payload_len + 8);
        buf.insert(buf.end(), AOT_MAGIC_BYTES, AOT_MAGIC_BYTES + 4);

        /* version word: carve from first 4 payload bytes if available, else 0 */
        uint8_t ver[4] = { 0, 0, 0, 0 };
        size_t taken = 0;
        for (; taken < 4 && taken < payload_len; taken++)
            ver[taken] = payload[taken];
        buf.insert(buf.end(), ver, ver + 4);

        /* rest of payload becomes the AOT section-list region */
        if (payload_len > taken)
            buf.insert(buf.end(), payload + taken, payload + payload_len);
    }

    if (buf.size() < 4)
        return 0;

    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = const_cast<char *>("");
    args.wasm_binary_freeable = freeable;

    char error_buf[128];
    error_buf[0] = '\0';

    /* libraries may write into the buffer; give our own mutable copy */
    std::vector<uint8_t> mutable_buf(buf);

    WASMModuleCommon *module = wasm_runtime_load_ex(
        (uint8_t *)mutable_buf.data(), (uint32_t)mutable_buf.size(), &args,
        error_buf, sizeof(error_buf));

    if (module) {
        wasm_runtime_unload(module);
    }

    return 0;
}