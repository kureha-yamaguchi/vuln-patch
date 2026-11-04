#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/*
 * H7: load_types sibling.
 *
 * Root cause: LEB readers (bh_leb_read via read_leb) trust that a count/length
 * field read from a section body is bounded by the true allocation end, but the
 * section buf_end is derived from a declared size. The interpreter Type section
 * parser (load_types / load_type_info) reads param_count / result_count and the
 * value-type bytes against a size-derived buf_end; an inflated param_count walks
 * off the allocation BEFORE any Code-section bytecode validation runs.
 *
 * New route / new evidence:
 *   - Build a Type-section-dominated WASM container in the harness so the fuzzer
 *     starts inside the Type-parse branch rather than the Code-parse branch the
 *     original PoC reached. The carved param_count field is handed to the library
 *     verbatim (full 32-bit range) so load_types sees the violating value.
 *   - Add a metamorphic determinism oracle: loading the exact same immutable
 *     bytes twice must yield the same accept/reject verdict. A fix that merely
 *     papers over the symptom with uninitialised/stale state would be caught here.
 */

static void
init_once()
{
    static bool inited = false;
    if (!inited) {
        wasm_runtime_init();
        inited = true;
    }
}

static void
put_uleb(std::vector<uint8_t> &v, uint64_t x)
{
    do {
        uint8_t b = (uint8_t)(x & 0x7f);
        x >>= 7;
        if (x)
            b |= 0x80;
        v.push_back(b);
    } while (x);
}

/* Build a WASM module whose Type section declares a func type with a
 * controlled param_count, then a few controlled value-type bytes.  The
 * section size is set to the actual bytes we emit so the section body
 * buf_end is tight; load_types will try to read param_count value-type
 * bytes from within that body. */
static std::vector<uint8_t>
build_type_section_module(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> m;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    m.insert(m.end(), hdr, hdr + 8);

    /* Carve controlling fields from the fuzz input. */
    uint32_t param_count = 0;
    uint32_t result_count = 0;
    size_t off = 0;
    if (size >= 4) {
        param_count = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                      | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        off = 4;
    }
    if (size >= 8) {
        result_count = (uint32_t)data[4] | ((uint32_t)data[5] << 8)
                       | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
        off = 8;
    }

    /* The remaining fuzz bytes become the value-type payload that
     * load_types will try to read param_count/result_count entries from.
     * We intentionally emit fewer bytes than the declared counts demand,
     * so a size-derived bound that trusts the counts over-reads. */
    const uint8_t *payload = data + off;
    size_t payload_len = (off <= size) ? (size - off) : 0;

    /* Build the func-type body: 0x60, uleb(param_count), <param bytes>,
     * uleb(result_count), <result bytes>. We do NOT pad the value-type
     * bytes to match the counts — the counts are attacker-controlled and
     * larger than the data present. */
    std::vector<uint8_t> functype;
    functype.push_back(0x60); /* func form */
    put_uleb(functype, param_count);
    /* emit at most a bounded slice of the payload as "param types" */
    size_t half = payload_len / 2;
    for (size_t i = 0; i < half; i++)
        functype.push_back(payload[i]);
    put_uleb(functype, result_count);
    for (size_t i = half; i < payload_len; i++)
        functype.push_back(payload[i]);

    /* Type section: id=1, size=uleb(type_count_bytes + functype),
     * type_count=1. */
    std::vector<uint8_t> secbody;
    put_uleb(secbody, 1); /* one type */
    secbody.insert(secbody.end(), functype.begin(), functype.end());

    m.push_back(0x01); /* section id: Type */
    put_uleb(m, secbody.size());
    m.insert(m.end(), secbody.begin(), secbody.end());

    return m;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 1)
        return 0;

    /* ---- Route A: anchor on the original mapping ----
     * If the input already looks like a full wasm/aot module (starts with
     * the wasm or aot magic), feed it through unchanged so the recorded PoC
     * still reaches the loader as a valid seed. This keeps the PoC a valid
     * input for this harness, but we then ALSO take the new Type-section
     * route below. */
    bool looks_like_module =
        (size >= 4 && data[0] == 0x00 && data[1] == 0x61 && data[2] == 0x73
         && data[3] == 0x6d);

    if (looks_like_module) {
        std::vector<uint8_t> raw(data, data + size);
        char err1[128] = { 0 };
        WASMModuleCommon *m1 = NULL;
        try {
            m1 = wasm_runtime_load((uint8_t *)raw.data(), (uint32)raw.size(),
                                   err1, sizeof(err1));
        }
        catch (...) {
            return 0;
        }
        if (m1) {
            /* Metamorphic determinism oracle: re-load identical bytes.
             * Any correct loader must give the same accept/reject verdict
             * for the same immutable input. */
            std::vector<uint8_t> raw2(data, data + size);
            char err2[128] = { 0 };
            WASMModuleCommon *m2 = NULL;
            try {
                m2 = wasm_runtime_load((uint8_t *)raw2.data(),
                                       (uint32)raw2.size(), err2, sizeof(err2));
            }
            catch (...) {
                wasm_runtime_unload(m1);
                return 0;
            }
            if (!m2) {
                fprintf(stderr,
                        "[oracle:load-determinism] identical module bytes "
                        "accepted then rejected: %s\n",
                        err2);
                std::abort();
            }
            wasm_runtime_unload(m2);
            wasm_runtime_unload(m1);
        }
        /* fall through to the Type-section route for extra coverage */
    }

    /* ---- Route B (new): craft a Type-section-heavy module and drive it
     * into the interpreter's load_types LEB parser. The declared
     * param_count / result_count are carved full-range from the fuzz bytes
     * and exceed the value-type bytes actually present. ---- */
    std::vector<uint8_t> crafted = build_type_section_module(data, size);

    char errb[128] = { 0 };
    WASMModuleCommon *mc = NULL;
    try {
        mc = wasm_runtime_load((uint8_t *)crafted.data(),
                               (uint32)crafted.size(), errb, sizeof(errb));
    }
    catch (...) {
        return 0;
    }

    if (mc) {
        /* Determinism oracle on the crafted buffer too. */
        std::vector<uint8_t> crafted2 = build_type_section_module(data, size);
        char errb2[128] = { 0 };
        WASMModuleCommon *mc2 = NULL;
        try {
            mc2 = wasm_runtime_load((uint8_t *)crafted2.data(),
                                    (uint32)crafted2.size(), errb2,
                                    sizeof(errb2));
        }
        catch (...) {
            wasm_runtime_unload(mc);
            return 0;
        }
        if (!mc2) {
            fprintf(stderr,
                    "[oracle:load-determinism] identical crafted type-section "
                    "module accepted then rejected: %s\n",
                    errb2);
            std::abort();
        }
        wasm_runtime_unload(mc2);
        wasm_runtime_unload(mc);
    }

    return 0;
}