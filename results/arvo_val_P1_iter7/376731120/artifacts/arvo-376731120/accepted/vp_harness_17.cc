#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "wasm_runtime_common.h"
#include "wasm_export.h"

using namespace std;

extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8_t *buf, uint32_t size, const LoadArgs *args,
                     char *error_buf, uint32_t error_buf_size);

extern "C" void
wasm_runtime_unload(WASMModuleCommon *module);

/*
 * H3 route: wasm_runtime_load_ex with an explicit LoadArgs whose
 * wasm_binary_freeable flag is flipped (which toggles
 * is_load_from_file_buf in the interpreter loader and changes which bounds
 * pointer the function-body parser trusts) -> wasm_load -> wasm_loader_load
 * -> load -> load_from_sections -> wasm_loader_prepare_bytecode -> read_leb
 * -> bh_leb_read.
 *
 * No accepted harness calls wasm_runtime_load_ex with wasm_binary_freeable
 * true as its primary route, so this opens a new argument-configuration path
 * into the same under-bounded code_size region.
 *
 * Container is emitted in-harness so the fuzzer starts inside a function body
 * whose declared body-size is small while the opcode/immediate stream (fuzz
 * controlled) can run past it; the per-function body size LEB and the trailing
 * opcode bytes are carved from the fuzz input and left unclamped.
 */

static void
append_u8(std::vector<uint8_t> &v, uint8_t b)
{
    v.push_back(b);
}

static void
build_module(std::vector<uint8_t> &m, const uint8_t *data, size_t size)
{
    /* \0asm version 1 */
    static const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00 };
    m.insert(m.end(), hdr, hdr + 8);

    /* Type section: one type () -> (), using fuzzed first param type byte
       carved from the input so the fuzzer can steer the signature. */
    uint8_t vt = (size > 0) ? data[0] : 0x7f; /* i32 by default */
    /* type section id=1 */
    append_u8(m, 0x01);
    append_u8(m, 0x05);        /* section size */
    append_u8(m, 0x01);        /* 1 type */
    append_u8(m, 0x60);        /* func form */
    append_u8(m, 0x01);        /* 1 param */
    append_u8(m, vt);          /* param type (fuzzed) */
    append_u8(m, 0x00);        /* 0 results */

    /* Function section id=3: one function, type 0 */
    append_u8(m, 0x03);
    append_u8(m, 0x02);
    append_u8(m, 0x01);
    append_u8(m, 0x00);

    /* Code section id=10. We put one function body.
       The body-size LEB is fuzz-controlled (carved byte), as is the trailing
       opcode+immediate stream. The body declared size is deliberately allowed
       to disagree with the real tail length, which is the root cause we probe:
       code_size derived from an unchecked body boundary. */

    uint8_t body_size = (size > 1) ? data[1] : 0x01;      /* fuzzed body size */
    uint8_t local_count = (size > 2) ? data[2] : 0x01;    /* fuzzed local decl count */
    uint8_t run_count = (size > 3) ? data[3] : 0x20;      /* fuzzed run count */
    uint8_t local_type = (size > 4) ? data[4] : 0x7f;     /* fuzzed local type */

    /* Build the actual body bytes: local decls then an opcode stream.
       We emit local.get (0x20) followed by whatever payload tail the fuzzer
       provides, so the immediate LEB may be truncated at EOF. */
    std::vector<uint8_t> body;
    append_u8(body, local_count);
    append_u8(body, run_count);
    append_u8(body, local_type);
    /* opcode + immediate, drawn from remaining fuzz bytes */
    append_u8(body, 0x20); /* local.get */
    size_t tail_off = 5;
    if (size > tail_off) {
        body.insert(body.end(), data + tail_off, data + size);
    }
    else {
        /* ensure the immediate is deliberately truncated */
        append_u8(body, 0x80); /* continuation bit set, no following byte */
    }

    /* code section: size then 1 function then declared body size then body */
    /* declared code-section size covers: count(1) + body-size LEB(1) + body */
    uint32_t sec_payload = 1 /*func count*/ + 1 /*body size byte*/ +
                           (uint32_t)body.size();
    append_u8(m, 0x0a);                 /* code section id */
    append_u8(m, (uint8_t)sec_payload); /* section size (single byte LEB) */
    append_u8(m, 0x01);                 /* 1 function */
    append_u8(m, body_size);            /* declared body size (fuzzed, may lie) */
    m.insert(m.end(), body.begin(), body.end());
}

static WASMModuleCommon *
try_load(std::vector<uint8_t> &bytes, bool freeable)
{
    LoadArgs args;
    memset(&args, 0, sizeof(args));
    args.name = "";
    args.wasm_binary_freeable = freeable;
#ifdef WASM_ENABLE_LOADER_HINTS
#endif
    char err[128];
    err[0] = '\0';
    return wasm_runtime_load_ex((uint8_t *)bytes.data(), (uint32_t)bytes.size(),
                                &args, err, sizeof(err));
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

    std::vector<uint8_t> mod;
    build_module(mod, data, size);

    /* Keep two independent copies: the library may consume/own the buffer
       when wasm_binary_freeable is true, so never reuse the same backing. */
    std::vector<uint8_t> modA = mod;
    std::vector<uint8_t> modB = mod;

    /* New route: freeable=true (C-API-style arg config). This flips
       is_load_from_file_buf inside the loader and drives the same bytes
       through the function-body parser with a different bounds assumption. */
    WASMModuleCommon *mA = try_load(modA, /*freeable=*/true);

    /* Anchor route: default-style arg config (freeable=false), the path the
       recorded PoC exercises, but reached here only after the new route ran. */
    WASMModuleCommon *mB = try_load(modB, /*freeable=*/false);

    /* Metamorphic oracle: the SAME module bytes must load-or-reject
       consistently regardless of the wasm_binary_freeable flag. Both configs
       parse the identical function-body stream; a divergence means the two
       arg paths disagree on whether the body boundaries are valid, which is
       exactly the kind of inconsistency the root-cause (bounds derived from
       the wrong pointer depending on load mode) would produce. Guard against
       benign divergence by requiring both to have been attempted on identical
       bytes (they were). */
    if ((mA != nullptr) != (mB != nullptr)) {
        fprintf(stderr,
                "[oracle:load_mode_divergence] same module bytes accepted "
                "under one wasm_binary_freeable setting but rejected under "
                "the other (A=%p freeable, B=%p non-freeable)\n",
                (void *)mA, (void *)mB);
        /* Flush before aborting so the oracle line is captured. */
        fflush(stderr);
        std::abort();
    }

    if (mA)
        wasm_runtime_unload(mA);
    if (mB)
        wasm_runtime_unload(mB);

    return 0;
}