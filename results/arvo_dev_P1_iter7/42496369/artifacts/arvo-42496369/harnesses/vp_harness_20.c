#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define MAXMOD (256*1024)

/* Drive the exact reference mapping: raw (data,size) -> parse/load/find "fib". */
static void run_module(IM3Environment env, const uint8_t *buf, size_t len, const char *fname)
{
    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, len);
    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == 0) {
            IM3Function f = NULL;
            /* CompileFunction -> CompileBlockStatements -> Compile_Load_Store */
            result = m3_FindFunction (&f, runtime, fname);
            (void) f;
        } else {
            m3_FreeModule (module);
        }
    }
    (void) result;
    m3_FreeRuntime (runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    static IM3Environment env = NULL;

    if (!inited) {
        env = m3_NewEnvironment ();
        inited = 1;
    }
    if (!env)
        return 0;

    if (size < 8 || size > MAXMOD) {
        return 0;
    }

    /* ---- ANCHOR: exact reference byte-to-API mapping. ----
     * The recorded PoC flows through here unchanged and reproduces its path. */
    run_module (env, data, size, "fib");

    /* ---- EXPLORE (H2): synthesize a module whose single function body ends
     * with a memory load/store opcode followed by caller-controlled (and
     * possibly truncated) LEB immediates, so Compile_Load_Store reads
     * alignHint/memoryOffset via ReadLEB_u32 at the tail of the code buffer.
     *
     * We carve the controlling fields from the fuzz input so libFuzzer owns
     * the opcode and the LEB immediate bytes (no clamping to safe values). */

    /* Memory section is required for load/store opcodes to validate at all. */

    /* Carve: tail of input supplies opcode + immediate bytes. */
    size_t carve_off = size / 2;
    const uint8_t *tail = data + carve_off;
    size_t tail_len = size - carve_off;
    if (tail_len > 64) tail_len = 64;   /* keep per-input work small */

    /* Choose a load/store opcode from a fuzz byte; default to i32.load (0x28). */
    uint8_t ldst = 0x28;
    if (tail_len >= 1) {
        uint8_t c = tail[0];
        /* Map into the memory load/store opcode window 0x28..0x3E. */
        ldst = (uint8_t)(0x28 + (c % (0x3E - 0x28 + 1)));
    }

    /* Immediate bytes that follow the opcode in the code body: fully fuzzed.
     * These become alignHint / memoryOffset LEBs (or get truncated). */
    uint8_t imm[32];
    size_t imm_len = 0;
    if (tail_len > 1) {
        imm_len = tail_len - 1;
        if (imm_len > sizeof(imm)) imm_len = sizeof(imm);
        memcpy (imm, tail + 1, imm_len);
    }

    /* Build the function body bytes (what comes after the code-size LEB):
     *   local-decl-count (0), <load/store opcode>, <fuzzed immediates...>
     * Deliberately NO trailing 0x0b (end) and possibly truncated immediates,
     * so the LEB reader can walk to / past wasmEnd. */
    uint8_t body[48];
    size_t bi = 0;
    body[bi++] = 0x00;       /* local decl count = 0 */
    body[bi++] = ldst;       /* the memory load/store opcode */
    for (size_t i = 0; i < imm_len && bi < sizeof(body); ++i)
        body[bi++] = imm[i];
    size_t body_len = bi;

    /* Assemble a minimal valid-ish module:
     *   magic+version
     *   type section   : one type () -> ()        [id 1]
     *   function section: one func of type 0      [id 3]
     *   memory section : one memory, min 1        [id 5]
     *   export section : export func 0 as "fib"   [id 7]
     *   code section   : one body = <body_len><body>   [id 10]
     */
    uint8_t mod[256];
    size_t m = 0;

    /* magic + version */
    mod[m++] = 0x00; mod[m++] = 0x61; mod[m++] = 0x73; mod[m++] = 0x6d;
    mod[m++] = 0x01; mod[m++] = 0x00; mod[m++] = 0x00; mod[m++] = 0x00;

    /* type section: id=1 len=4 count=1 (0x60) 0 params 0 results */
    mod[m++] = 0x01; mod[m++] = 0x04;
    mod[m++] = 0x01; mod[m++] = 0x60; mod[m++] = 0x00; mod[m++] = 0x00;

    /* function section: id=3 len=2 count=1 typeidx=0 */
    mod[m++] = 0x03; mod[m++] = 0x02;
    mod[m++] = 0x01; mod[m++] = 0x00;

    /* memory section: id=5 len=3 count=1 flags=0 min=1 */
    mod[m++] = 0x05; mod[m++] = 0x03;
    mod[m++] = 0x01; mod[m++] = 0x00; mod[m++] = 0x01;

    /* export section: id=7 len=? count=1 name "fib"(3) kind=0(func) idx=0 */
    {
        /* body: count(1) namelen(3) 'f''i''b' kind(0) idx(0) = 1+1+3+1+1 = 7 */
        mod[m++] = 0x07; mod[m++] = 0x07;
        mod[m++] = 0x01;                 /* export count */
        mod[m++] = 0x03;                 /* name length */
        mod[m++] = 'f'; mod[m++] = 'i'; mod[m++] = 'b';
        mod[m++] = 0x00;                 /* kind: func */
        mod[m++] = 0x00;                 /* func index */
    }

    /* code section: id=10 len count=1 <bodysize LEB><body>
     * bodysize is a single-byte LEB (body_len < 128 guaranteed). */
    {
        size_t code_payload = 1 /*count*/ + 1 /*bodysize LEB*/ + body_len;
        /* code_payload < 128, encode section length as one byte */
        mod[m++] = 0x0a;
        mod[m++] = (uint8_t) code_payload;
        mod[m++] = 0x01;                 /* func body count */
        mod[m++] = (uint8_t) body_len;   /* body size LEB */
        for (size_t i = 0; i < body_len && m < sizeof(mod); ++i)
            mod[m++] = body[i];
    }

    /* Drive the synthetic module through the same public API path,
     * reaching Compile_Load_Store via CompileFunction -> CompileBlockStatements. */
    run_module (env, mod, m, "fib");

    return 0;
}