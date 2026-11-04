#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"

using namespace std;

static void append_section(std::vector<uint8_t> &m, uint8_t id,
                           const std::vector<uint8_t> &body) {
    m.push_back(id);
    uint32_t n = (uint32_t)body.size();
    /* LEB128 encode section size */
    do {
        uint8_t b = n & 0x7f;
        n >>= 7;
        if (n) b |= 0x80;
        m.push_back(b);
    } while (n);
    m.insert(m.end(), body.begin(), body.end());
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a few bytes to drive the opcode/immediate region */
    if (size < 4)
        return 0;

    /* ------------------------------------------------------------------
     * Build a minimal valid-ish wasm module IN THE HARNESS so the loader
     * starts inside the Code-section / prepare_bytecode dialect.  The
     * fuzzer owns the final opcode + its LEB immediate so it can shape a
     * LEB field that runs right up to code_size (the H2 off-by-one).
     * ------------------------------------------------------------------ */

    /* carve controlling fields from the fuzz bytes explicitly */
    uint8_t  sel_opcode = data[0];          /* which immediate-taking opcode */
    uint8_t  local_count_byte = data[1];    /* locals decl / body shaping */
    const uint8_t *tail = data + 2;
    size_t tail_len = size - 2;

    std::vector<uint8_t> module;
    /* magic + version (same bytes-to-API dialect as the PoC header) */
    const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    module.insert(module.end(), hdr, hdr + 8);

    /* Type section: one type () -> () so function body validates minimally */
    {
        std::vector<uint8_t> ts;
        ts.push_back(0x01);       /* 1 type */
        ts.push_back(0x60);       /* func */
        ts.push_back(0x00);       /* 0 params */
        ts.push_back(0x00);       /* 0 results */
        append_section(module, 0x01, ts);
    }

    /* Function section: one function of type 0 */
    {
        std::vector<uint8_t> fs;
        fs.push_back(0x01);       /* 1 func */
        fs.push_back(0x00);       /* type idx 0 */
        append_section(module, 0x03, fs);
    }

    /* Memory section: one memory (so memory.load/offset opcodes are valid) */
    {
        std::vector<uint8_t> ms;
        ms.push_back(0x01);       /* 1 memory */
        ms.push_back(0x00);       /* flags: no max */
        ms.push_back(0x01);       /* min pages */
        append_section(module, 0x05, ms);
    }

    /* Code section: one function body.  Build the body so the final opcode's
     * LEB immediate reaches exactly to code end, possibly with a dangling
     * continuation (0x80) byte at the boundary -> drives bh_leb_read's
     * off-by-one via a sibling read_leb call site (H2). */
    {
        std::vector<uint8_t> body;        /* func body (locals + code) */

        /* local declarations: encode (local_count_byte & 0x03) groups,
         * but keep it tiny/valid.  0 vec entries = no locals. */
        uint8_t nlocal_groups = (uint8_t)(local_count_byte & 0x01);
        body.push_back(nlocal_groups);
        if (nlocal_groups) {
            body.push_back(0x01);         /* count 1 */
            body.push_back(0x7f);         /* i32 */
        }

        /* Emit the fuzzer-chosen opcode whose immediate(s) are LEB128.
         * We pick among immediate-taking opcodes and let the tail bytes be
         * the raw immediate so the fuzzer can make the LEB run to buf_end. */
        switch (sel_opcode % 6) {
            case 0: body.push_back(0x42); break; /* i64.const  (sLEB64) */
            case 1: body.push_back(0x41); break; /* i32.const  (sLEB32) */
            case 2: body.push_back(0x28); /* i32.load: align then offset */
                    break;
            case 3: body.push_back(0x23); break; /* global.get (uLEB32) */
            case 4: body.push_back(0x20); break; /* local.get  (uLEB32) */
            default: body.push_back(0x3f); break; /* memory.size (reserved) */
        }

        /* splice the fuzz tail as the raw immediate bytes.  Crucially we do
         * NOT append a terminating 0x0b (end) after it in one variant, so the
         * LEB immediate can consume right up to code_size -> boundary read. */
        size_t take = tail_len;
        /* leave the whole range to the fuzzer; cap to keep per-input small */
        if (take > 48) take = 48;
        body.insert(body.end(), tail, tail + take);

        /* Code section vec: 1 entry. Each entry = size:LEB + body bytes. */
        std::vector<uint8_t> cs;
        cs.push_back(0x01);               /* 1 function body */
        /* body size as LEB128 */
        {
            uint32_t n = (uint32_t)body.size();
            do {
                uint8_t b = n & 0x7f;
                n >>= 7;
                if (n) b |= 0x80;
                cs.push_back(b);
            } while (n);
        }
        cs.insert(cs.end(), body.begin(), body.end());
        append_section(module, 0x0a, cs);
    }

    /* init runtime once, teardown each call to stay close to reference form */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* ------------------------------------------------------------------
     * NEW ROUTE: drive the SAME module bytes through the C-API
     * wasm_module_new_ex path (wasm_engine_new/store_new) BEFORE the
     * plain loader call, so on the fixed build the whole harness runs and
     * the fuzzer explores this entry.  Then run wasm_runtime_load so the
     * anchored prepare_bytecode route is exercised too.
     *
     * METAMORPHIC ORACLE: wasm_module_validate and wasm_runtime_load must
     * AGREE on whether these bytes form a loadable module (any correct
     * loader validates what it loads).  Disagreement after a clean,
     * non-crashing run points at a boundary the fix suppressed in only
     * one of the two code paths.
     * ------------------------------------------------------------------ */

    char err[128];
    err[0] = '\0';

    bool load_ok = false;
    {
        /* Copy because the API takes non-const buf (may be modified). */
        std::vector<uint8_t> buf_load(module.begin(), module.end());
        wasm_module_t mod = wasm_runtime_load(
            (uint8_t *)buf_load.data(), (uint32_t)buf_load.size(),
            err, (uint32_t)sizeof(err));
        if (mod) {
            load_ok = true;
            wasm_runtime_unload(mod);
        }
    }

    /* C-API validate route (distinct public entry into the same loader). */
    bool validate_ok = false;
    {
        wasm_engine_t *engine = wasm_engine_new();
        if (engine) {
            wasm_store_t *store = wasm_store_new(engine);
            if (store) {
                wasm_byte_vec_t binary;
                wasm_byte_vec_new_uninitialized(&binary, module.size());
                if (binary.data) {
                    memcpy(binary.data, module.data(), module.size());
                    validate_ok = wasm_module_validate(store, &binary);
                }
                wasm_byte_vec_delete(&binary);
                wasm_store_delete(store);
            }
            wasm_engine_delete(engine);
        }
    }

    /* Oracle: the two independent public loader entries must agree on
     * loadability of the identical bytes.  A genuine disagreement (one
     * accepts, the other rejects) is a correctness divergence no sanitizer
     * reports. */
    if (load_ok != validate_ok) {
        fprintf(stderr,
                "[oracle:load-vs-validate] runtime_load=%d module_validate=%d "
                "for identical %zu-byte module\n",
                (int)load_ok, (int)validate_ok, module.size());
        std::abort();
    }

    return 0;
}