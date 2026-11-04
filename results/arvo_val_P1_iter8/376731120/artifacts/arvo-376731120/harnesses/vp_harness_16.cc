#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"

/* The C API public entry points we route through. */
extern "C" wasm_engine_t *wasm_engine_new(void);
extern "C" void wasm_engine_delete(wasm_engine_t *);
extern "C" wasm_store_t *wasm_store_new(wasm_engine_t *);
extern "C" void wasm_store_delete(wasm_store_t *);
extern "C" wasm_module_t *wasm_module_new(wasm_store_t *,
                                          const wasm_byte_vec_t *binary);
extern "C" void wasm_module_delete(wasm_module_t *);

/* Helper: append an unsigned LEB128 value. */
static void push_uleb(std::vector<uint8_t> &v, uint32_t x)
{
    do {
        uint8_t b = x & 0x7f;
        x >>= 7;
        if (x)
            b |= 0x80;
        v.push_back(b);
    } while (x);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a few controlling fields from the fuzz input; the rest is the
     * fuzzer-owned opcode/immediate tail spliced into the function body. */
    if (size < 4)
        return 0;

    /* Controlling fields pulled from the leading bytes. The fuzzer gets the
     * FULL range of these; we do not clamp to "safe" values. */
    uint8_t ctl_opcode = data[0];       /* last opcode in the body */
    uint8_t ctl_codesize_fudge = data[1]; /* perturbs declared code_size */
    uint8_t ctl_valtype = data[2];      /* function param value type */
    uint8_t ctl_flags = data[3];        /* route / shape flags */

    const uint8_t *tail = data + 4;
    size_t tail_len = size - 4;

    /* ---- Build a WASM module around these fields ---- */
    std::vector<uint8_t> m;

    /* magic + version */
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    m.insert(m.end(), hdr, hdr + 8);

    /* Type section (id=1): 1 func type, 1 param (ctl_valtype), 0 results */
    {
        std::vector<uint8_t> sec;
        push_uleb(sec, 1);           /* count */
        sec.push_back(0x60);         /* func form */
        push_uleb(sec, 1);           /* param count */
        sec.push_back(ctl_valtype);  /* param type (fuzzer-owned) */
        push_uleb(sec, 0);           /* result count */

        m.push_back(0x01);
        push_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* Function section (id=3): func 0 -> type 0 */
    {
        std::vector<uint8_t> sec;
        push_uleb(sec, 1);   /* count */
        push_uleb(sec, 0);   /* type idx 0 */

        m.push_back(0x03);
        push_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* Memory section (id=5): 1 memory, min 0 — so memory-access opcodes have
     * a memory to target (helps opcode 0x28 i32.load reach LEB immediates). */
    {
        std::vector<uint8_t> sec;
        push_uleb(sec, 1);   /* count */
        sec.push_back(0x00); /* flags: only min */
        push_uleb(sec, 0);   /* min pages */

        m.push_back(0x05);
        push_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* Code section (id=10): 1 body. The body's code_size is declared from the
     * body contents; then we optionally over-declare it so that func->code_end
     * no longer bounds the real buffer (the H1 root cause). */
    {
        /* Build the function body contents:
         *   local decl count = 0
         *   last opcode = ctl_opcode (fuzzer-owned)
         *   followed by the raw fuzz tail, which may be a truncated/overlong
         *   LEB immediate for that opcode.
         */
        std::vector<uint8_t> body;
        push_uleb(body, 0);          /* local decl count */
        body.push_back(ctl_opcode);  /* opcode whose immediate we corrupt */
        body.insert(body.end(), tail, tail + tail_len);

        /* Declared code_size: nominal is body.size(). We perturb it so a
         * fraction of inputs declare a size past the real body / section
         * bounds. ctl_codesize_fudge drives the over-declaration. */
        uint32_t declared = (uint32_t)body.size();
        if (ctl_flags & 0x01) {
            /* over-declare the body size — the core H1 corruption */
            declared += (uint32_t)ctl_codesize_fudge + 1u;
        }
        else if (ctl_flags & 0x02) {
            /* under-declare, ending the body mid-opcode/mid-LEB */
            if (declared > (uint32_t)(ctl_codesize_fudge & 0x0f))
                declared -= (uint32_t)(ctl_codesize_fudge & 0x0f);
        }

        std::vector<uint8_t> sec;
        push_uleb(sec, 1);           /* body count */
        push_uleb(sec, declared);    /* code_size (possibly inflated) */
        sec.insert(sec.end(), body.begin(), body.end());

        m.push_back(0x0a);
        /* Section size: use the real emitted content size so the section
         * header is self-consistent; the code_size field above is what lies. */
        push_uleb(m, (uint32_t)sec.size());
        m.insert(m.end(), sec.begin(), sec.end());
    }

    /* Optionally truncate the whole module so the Code section's declared
     * code_size runs past the actual allocation end (mirrors "section size vs.
     * actual input buffer length" in the root cause). */
    if (ctl_flags & 0x04) {
        uint32_t cut = (uint32_t)ctl_codesize_fudge % 8u;
        while (cut-- && m.size() > 8)
            m.pop_back();
    }

    /* ---- Initialise the runtime once ---- */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /* ---- Route IN through the C API (wasm_module_new_ex path) ----
     * wasm_engine_new / wasm_store_new / wasm_module_new drives
     * wasm_runtime_load_ex -> wasm_load -> wasm_loader_load ->
     * load -> load_from_sections -> wasm_loader_prepare_bytecode ->
     * read_leb -> bh_leb_read, i.e. the H1 site, via a public entry point
     * not used by the accepted harnesses for this anchor. */
    wasm_engine_t *engine = NULL;
    wasm_store_t *store = NULL;
    wasm_module_t *module = NULL;

    try {
        engine = wasm_engine_new();
        if (!engine)
            return 0;

        store = wasm_store_new(engine);
        if (!store) {
            wasm_engine_delete(engine);
            return 0;
        }

        /* Build the wasm_byte_vec_t binary the C API expects. The bytes are
         * passed exactly as built (no re-encoding), keeping the PoC a valid
         * seed for the Code-section LEB over-read. */
        wasm_byte_vec_t binary;
        memset(&binary, 0, sizeof(binary));
        binary.size = m.size();
        binary.data = (wasm_byte_t *)m.data();
        binary.num_elems = m.size();
        binary.size_of_elem = 1;
        binary.lock = NULL;

        module = wasm_module_new(store, &binary);

        if (module) {
            wasm_module_delete(module);
            module = NULL;
        }

        wasm_store_delete(store);
        store = NULL;
        wasm_engine_delete(engine);
        engine = NULL;
    }
    catch (...) {
        /* Match the project's own defensive style: never let an exception
         * escape the harness. */
        return 0;
    }

    return 0;
}