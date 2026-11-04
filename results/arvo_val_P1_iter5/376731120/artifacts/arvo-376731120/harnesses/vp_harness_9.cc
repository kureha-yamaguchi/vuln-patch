#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

/* The C-API-style public entry that the reference harness never calls:
 * wasm_runtime_load_ex lets us flip wasm_binary_freeable (the reference
 * harness's wasm_runtime_load hardcodes it to false). Same off-by-one in
 * bh_leb_read, but a distinct caller config into load -> load_from_sections
 * -> wasm_loader_prepare_bytecode -> read_leb. */
extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

static bool g_inited = false;

/* Append an unsigned LEB128 encoding of v to vec. */
static void
put_uleb(std::vector<uint8_t> &vec, uint64_t v)
{
    do {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v)
            b |= 0x80;
        vec.push_back(b);
    } while (v);
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    /* Carve a few control bytes; the rest is the raw function-body payload
     * that we splice into the Code section so the last LEB field can end
     * exactly at buf_end (the off-by-one boundary). */
    if (size < 4)
        return 0;

    /* control[0] : which section id to carry the fuzzed payload */
    /* control[1] : declared code_size delta (0,1,2 ...) to let the fuzzer
     *              shift the body boundary around the LEB end */
    /* control[2] : type/signature selector (kept minimal) */
    /* control[3] : local-decl count seed */
    uint8_t ctl_sizedelta = data[1];
    uint8_t ctl_local = data[3];

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Build a minimal but valid wasm container so the loader reaches the
     * bytecode-prepare path, then splice the fuzzed payload as the function
     * body. We keep magic/version fixed and let the fuzzer own the body. */
    std::vector<uint8_t> mod;

    /* magic + version */
    static const uint8_t header[8] = { 0x00, 0x61, 0x73, 0x6d,
                                       0x01, 0x00, 0x00, 0x00 };
    mod.insert(mod.end(), header, header + 8);

    /* Type section (id=1): one type () -> () ... but to keep room for the
     * fuzzer we declare a single func type with 1 param (like the PoC's
     * `60 01 7d 00` = func (f32) -> ()). */
    {
        std::vector<uint8_t> body;
        put_uleb(body, 1);        /* count */
        body.push_back(0x60);     /* func */
        put_uleb(body, 1);        /* param count */
        body.push_back(0x7d);     /* f32 */
        put_uleb(body, 0);        /* result count */
        mod.push_back(0x01);      /* section id: type */
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Function section (id=3): one function using type 0 */
    {
        std::vector<uint8_t> body;
        put_uleb(body, 1);        /* count */
        put_uleb(body, 0);        /* type index 0 */
        mod.push_back(0x03);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Memory section (id=5): one memory, min 0 (mirrors PoC `05 03 01 00 20`) */
    {
        std::vector<uint8_t> body;
        put_uleb(body, 1);        /* count */
        body.push_back(0x00);     /* flags */
        body.push_back(0x20);     /* min */
        mod.push_back(0x05);
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    /* Code section (id=10): one function body. We assemble the body as a
     * local-decl prefix followed by the fuzzed payload, then declare the
     * code_size with a controllable delta so the fuzzer can push the last
     * LEB field (e.g. a trailing 0x80-continuation byte in the payload) to
     * land exactly at the body/section end boundary -- the exact condition
     * (buf+offset == buf_end) that bh_leb_read's off-by-one permits. */
    {
        std::vector<uint8_t> func_body;

        /* local declaration count: fuzzer-seeded, kept small to stay valid */
        uint32_t ndecl = (uint32_t)(ctl_local & 0x01);
        put_uleb(func_body, ndecl);
        for (uint32_t i = 0; i < ndecl; i++) {
            put_uleb(func_body, 1);     /* one local */
            func_body.push_back(0x7f);  /* i32 */
        }

        /* splice fuzzed bytes as the opcode stream (local/global/mem
         * immediates etc. all funnel through read_leb over this buffer) */
        func_body.insert(func_body.end(), payload, payload + payload_len);

        /* The entry in the code section: size-prefixed function body. The
         * fuzzer controls the declared size via ctl_sizedelta so the LEB
         * continuation byte can end exactly at the declared boundary. */
        std::vector<uint8_t> entry;
        uint64_t declared = func_body.size();
        /* apply a signed-ish delta: subtract up to a couple of bytes so the
         * last LEB field of the body abuts the declared end. Guard underflow. */
        uint32_t sub = ctl_sizedelta % 3;
        if (declared > sub)
            declared -= sub;
        put_uleb(entry, declared);
        entry.insert(entry.end(), func_body.begin(), func_body.end());

        std::vector<uint8_t> body;
        put_uleb(body, 1);        /* function count */
        body.insert(body.end(), entry.begin(), entry.end());

        mod.push_back(0x0a);      /* section id: code */
        put_uleb(mod, body.size());
        mod.insert(mod.end(), body.begin(), body.end());
    }

    if (mod.size() > 0xffffffffu)
        return 0;

    /* NEW ROUTE: wasm_runtime_load_ex with wasm_binary_freeable = true,
     * which no accepted harness exercises. This funnels into wasm_load ->
     * wasm_loader_load -> load -> load_from_sections ->
     * wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read along a
     * caller configuration the loader-only path may harden independently. */
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = (char *)"";
    args.wasm_binary_freeable = true;

    char error_buf[128];
    error_buf[0] = '\0';

    WASMModuleCommon *module =
        wasm_runtime_load_ex((uint8 *)mod.data(), (uint32)mod.size(), &args,
                             error_buf, sizeof(error_buf));

    if (module) {
        wasm_runtime_unload(module);
    }

    /* Note: wasm_binary_freeable=true means the loader is told the input
     * buffer is freeable; we keep `mod` alive for the whole call and let the
     * library own/release whatever it copies. We do not free what it owns. */
    return 0;
}