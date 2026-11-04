#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "wasm_c_api.h"

// Public C-API entry points (declared in wasm_c_api.h); listed here to be safe.
extern "C" wasm_engine_t *wasm_engine_new(void);
extern "C" void wasm_engine_delete(wasm_engine_t *);
extern "C" wasm_store_t *wasm_store_new(wasm_engine_t *);
extern "C" void wasm_store_delete(wasm_store_t *);
extern "C" bool wasm_module_validate(wasm_store_t *store,
                                     const wasm_byte_vec_t *binary);

/*
 * H3 route: drive fuzz bytes into wasm_loader_prepare_bytecode via the WASM
 * C-API module-validation path (wasm_module_validate -> wasm_runtime_load ->
 * wasm_loader_load -> load -> load_from_sections -> prepare_bytecode).
 *
 * This is a public entry point NOT exercised by any accepted harness
 * (they only call wasm_runtime_load directly). The C-API constructs its own
 * LoadArgs internally, so this is a genuinely different code path into the
 * same crash region.
 *
 * Container strategy: the fuzzer owns the trailing code-section bytes. We
 * build a minimal module whose code section's function body ends in an
 * opcode (e.g. local.get 0x20) whose LEB immediate is truncated — exactly
 * the shape that makes wasm_loader_prepare_bytecode's read_leb/bh_leb_read
 * run off a code_size that was never bounds-checked against the body.
 *
 * We also emit the fuzz bytes directly as a whole module on alternate
 * iterations so mutations of the recorded PoC (which IS a whole module)
 * remain valid seeds.
 */

static void append_u8(std::vector<uint8_t> &v, uint8_t b) { v.push_back(b); }

static void append_bytes(std::vector<uint8_t> &v, const uint8_t *p, size_t n)
{
    v.insert(v.end(), p, p + n);
}

// Emit a LEB128 u32 (unsigned).
static void append_uleb(std::vector<uint8_t> &v, uint32_t x)
{
    do {
        uint8_t b = x & 0x7f;
        x >>= 7;
        if (x)
            b |= 0x80;
        append_u8(v, b);
    } while (x);
}

static void run_validate(const uint8_t *buf, size_t len)
{
    if (len < 4 || len > (1u << 24))
        return;

    wasm_engine_t *engine = wasm_engine_new();
    if (!engine)
        return;
    wasm_store_t *store = wasm_store_new(engine);
    if (!store) {
        wasm_engine_delete(engine);
        return;
    }

    wasm_byte_vec_t binary;
    wasm_byte_vec_new_uninitialized(&binary, len);
    if (binary.data) {
        memcpy(binary.data, buf, len);
        // Drive the real library validation path (this reaches the loader /
        // prepare_bytecode region that owns the crash).
        (void)wasm_module_validate(store, &binary);
    }
    wasm_byte_vec_delete(&binary);

    wasm_store_delete(store);
    wasm_engine_delete(engine);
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

    if (size < 2)
        return 0;

    // First carved byte selects the container mode; the rest is the payload
    // the fuzzer controls.
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    // Mode A: treat the whole input as a module and push it through the
    // C-API validation route. This keeps the recorded PoC (a full module)
    // a valid seed — mutations flow straight into the loader.
    if ((mode & 1) == 0) {
        run_validate(data, size);
        return 0;
    }

    // Mode B: synthesize a minimal module and splice the fuzz payload into
    // the code-section function body, so the fuzzer starts already inside a
    // well-formed wrapper whose body ends in a truncated opcode immediate.
    //
    // Module layout:
    //   magic/version
    //   type section:  one type () -> ()
    //   function section: one func of type 0
    //   code section:  one body = [local_decl_count=0][payload...]
    //
    // The fuzzer owns `payload`, i.e. the opcode bytes and any (truncated)
    // immediates after the local declarations — the controlling field for
    // the prepare_bytecode overread.

    std::vector<uint8_t> mod;
    // magic + version
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    append_bytes(mod, hdr, 8);

    // Type section (id=1): one functype () -> ()
    {
        std::vector<uint8_t> sec;
        append_uleb(sec, 1);     // count = 1
        append_u8(sec, 0x60);    // func form
        append_uleb(sec, 0);     // param count
        append_uleb(sec, 0);     // result count
        append_u8(mod, 0x01);
        append_uleb(mod, (uint32_t)sec.size());
        append_bytes(mod, sec.data(), sec.size());
    }

    // Function section (id=3): one function, type idx 0
    {
        std::vector<uint8_t> sec;
        append_uleb(sec, 1);     // count = 1
        append_uleb(sec, 0);     // type index 0
        append_u8(mod, 0x03);
        append_uleb(mod, (uint32_t)sec.size());
        append_bytes(mod, sec.data(), sec.size());
    }

    // Code section (id=10): one body.
    // Body = [local_decl_count = 0][ fuzz payload ... ]
    //
    // We carve the declared body size from a fuzz byte so the fuzzer can
    // drive the mismatch between the declared body size and the real code
    // stream — the exact assumption that prepare_bytecode trusts. We do NOT
    // clamp it to the "correct" value: the fuzzer gets the full range.
    {
        // local decl count = 0 (one byte) then the payload opcodes.
        std::vector<uint8_t> body;
        append_u8(body, 0x00);               // 0 local declarations
        if (plen > 1) {
            // Reserve one payload byte to control the declared body size.
            // Remaining payload becomes the opcode stream.
            append_bytes(body, payload + 1, plen - 1);
        } else {
            append_bytes(body, payload, plen);
        }

        // Declared body size: carve from payload[0] but allow the full byte
        // range (incl. deliberately-too-small values that cause the overread).
        uint32_t declared_body_size =
            (plen > 1) ? (uint32_t)payload[0] : (uint32_t)body.size();

        std::vector<uint8_t> sec;
        append_uleb(sec, 1);                 // func body count = 1
        append_uleb(sec, declared_body_size);// body size (fuzzer-controlled!)
        append_bytes(sec, body.data(), body.size());

        append_u8(mod, 0x0a);
        append_uleb(mod, (uint32_t)sec.size());
        append_bytes(mod, sec.data(), sec.size());
    }

    run_validate(mod.data(), mod.size());

    return 0;
}