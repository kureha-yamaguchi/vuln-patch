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

/* AOT container constants: from core/iwasm/aot/aot_loader.c, load():
 *   read_uint32 magic_number must equal AOT_MAGIC_NUMBER
 *   read_uint32 version must equal AOT_CURRENT_VERSION
 * get_package_type() distinguishes bytecode ("\0asm") from AOT ("\0aot").
 * The AOT magic bytes are "\0aot" in wamr. Version is a small integer that
 * the fuzzer must match; we expose it as a carved field so mutations can
 * discover the accepted value instead of us guessing wrong and bailing.
 *
 * We do NOT re-implement create_sections() / the section framing; we only
 * emit the fixed 8-byte header prefix and splice the fuzzed payload into the
 * section-list bytes so the real aot_loader.c parses them. The fuzzer owns
 * every count/size field inside, which is exactly the H4 controlling input:
 * a FUNCTION/INIT_DATA section whose declared element count exceeds its
 * section_body_size, driving read_leb past the section/body end.
 */

static void ensure_init()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

/* AOT magic number bytes, little-endian word "\0aot". In wamr this is
 * 'a'<<8 | 'o'<<16 | 't'<<24 style encoding; the canonical first four bytes
 * of an AOT file are 0x00 0x61 0x6f 0x74 ("\0aot"), analogous to "\0asm". */
static const uint8_t AOT_MAGIC_BYTES[4] = { 0x00, 0x61, 0x6f, 0x74 };

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size == 0)
        return 0;

    /* ---- ROUTE 1 (anchor): keep the reference harness mapping EXACTLY. ----
     * Feed the raw (data,size) to wasm_runtime_load with the same buffer
     * construction (a mutable copy) and no length prefix / re-encoding.
     * This preserves the recorded PoC's path into the interpreter loader
     * (get_package_type -> Wasm_Module_Bytecode -> wasm_load -> ...
     *  -> wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read), so the
     * seed still crashes the vulnerable build at the known site. */
    {
        std::vector<uint8_t> raw(data, data + size);
        WASMModuleCommon *m =
            wasm_runtime_load(raw.data(), (uint32)raw.size(), nullptr, 0);
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---- ROUTE 2 (new): drive the SAME bytes into the AOT loader. ----
     * This opens the aot_loader.c route (load -> load_from_sections ->
     * load_function_section / load_init_data_section), which no accepted
     * harness reaches. We build a minimal AOT container in the harness:
     * fixed magic + a carved version word, then splice the fuzzed payload as
     * the section-list bytes. get_package_type() sees the AOT magic and
     * wasm_runtime_load dispatches to aot_load_from_aot_file -> load, where
     * create_sections() walks the fuzzer-owned section framing. The fuzzer
     * owns every section_body_size and element count, which is the H4
     * controlling field set (count-vs-body-size mismatch). */
    {
        /* Carve a version word from the first bytes so mutations can land on
         * the accepted AOT_CURRENT_VERSION; give libFuzzer the whole range. */
        uint32_t version = 0;
        if (size >= 4) {
            version = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                      | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        }

        /* Payload = the remainder of the fuzz input after the carved version
         * bytes, treated as the AOT section list. If the input is shorter
         * than the carve, use the whole thing as payload. */
        const uint8_t *payload;
        size_t payload_size;
        if (size > 4) {
            payload = data + 4;
            payload_size = size - 4;
        }
        else {
            payload = data;
            payload_size = size;
        }

        /* Container: [4 bytes magic][4 bytes version][payload...] */
        std::vector<uint8_t> aot;
        aot.reserve(8 + payload_size);
        aot.insert(aot.end(), AOT_MAGIC_BYTES, AOT_MAGIC_BYTES + 4);
        aot.push_back((uint8_t)(version & 0xff));
        aot.push_back((uint8_t)((version >> 8) & 0xff));
        aot.push_back((uint8_t)((version >> 16) & 0xff));
        aot.push_back((uint8_t)((version >> 24) & 0xff));
        aot.insert(aot.end(), payload, payload + payload_size);

        WASMModuleCommon *m =
            wasm_runtime_load(aot.data(), (uint32)aot.size(), nullptr, 0);
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    /* ---- ROUTE 3 (new): also offer the raw bytes with a forced AOT magic. ---
     * Some PoCs/mutants carry their own version word right after the magic;
     * rather than carve, splice the AOT magic over the first 4 bytes of the
     * original input and feed it unchanged otherwise. This gives the AOT
     * create_sections() a second, differently-framed view of the same bytes,
     * widening the set of section-count/body-size combinations the fuzzer can
     * reach inside aot_loader.c without us second-guessing its framing. */
    if (size >= 8) {
        std::vector<uint8_t> aot2(data, data + size);
        memcpy(aot2.data(), AOT_MAGIC_BYTES, 4);
        WASMModuleCommon *m =
            wasm_runtime_load(aot2.data(), (uint32)aot2.size(), nullptr, 0);
        if (m) {
            wasm_runtime_unload(m);
        }
    }

    return 0;
}