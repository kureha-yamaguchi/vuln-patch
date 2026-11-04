#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H2: Compile_Load_Store sibling of the ReadLebUnsigned unchecked-pointer bug.
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> m3_ParseModule / m3_LoadModule
 *          -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *          -> (* opinfo->compiler)(o, opcode)  with a memory load/store opcode
 *          -> Compile_Load_Store -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * The scaffold is built in-harness: a minimal valid wasm module whose single
 * function body ends with a load/store opcode and (optionally) no / truncated
 * immediate bytes, so that Compile_Load_Store calls ReadLEB_u32 with o->wasm
 * already at or past o->wasmEnd -- exercising the same unchecked advancing
 * pointer that crashed inside ReadLebUnsigned via InitElements.
 *
 * To avoid the already-found unrelated crashes (constant-expression /
 * data-segment stack overflow in op_Const64, and wild-jump during compiled
 * code-page execution), we:
 *   - never call the function (no m3_CallV / execution),
 *   - never include data/global/element init expressions that trigger
 *     EvaluateExpression at load time,
 *   - keep the module to only type + function + code sections.
 *
 * We still feed the raw PoC bytes to m3_ParseModule in a second attempt so the
 * recorded PoC remains a valid seed that reaches the anchored region.
 */

static int initialised = 0;

/* Append an unsigned LEB128 value. */
static size_t put_uleb(uint8_t *buf, size_t pos, uint32_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[pos++] = b;
    } while (v);
    return pos;
}

/*
 * Build a wasm module whose single function body is:
 *   <locals-count=0> <fuzz-driven load/store opcode and trailing bytes>
 * The load/store opcode (0x28..0x3e range) is the final opcode so its two
 * immediate LEBs (alignHint, memoryOffset) are read from the tail of the
 * code buffer.  The fuzzer owns the opcode byte and the trailing immediate
 * bytes, so it can truncate them to push o->wasm to/past o->wasmEnd.
 */
static void run_crafted(IM3Environment env, const uint8_t *data, size_t size)
{
    /* Carve: first byte = load/store opcode selector, rest = tail bytes. */
    uint8_t op = 0x28;                 /* i32.load by default */
    const uint8_t *tail = data;
    size_t tail_len = size;
    if (size >= 1) {
        /* constrain to the memory load/store opcode group 0x28..0x3e */
        op = 0x28 + (data[0] % (0x3e - 0x28 + 1));
        tail = data + 1;
        tail_len = size - 1;
    }
    /* cap tail so the overall module stays small/fast */
    if (tail_len > 64) tail_len = 64;

    uint8_t mod[256];
    size_t p = 0;

    /* magic + version */
    mod[p++] = 0x00; mod[p++] = 0x61; mod[p++] = 0x73; mod[p++] = 0x6d;
    mod[p++] = 0x01; mod[p++] = 0x00; mod[p++] = 0x00; mod[p++] = 0x00;

    /* ---- type section (id 1): one type () -> () ---- */
    mod[p++] = 0x01;        /* section id */
    mod[p++] = 0x04;        /* section size */
    mod[p++] = 0x01;        /* num types */
    mod[p++] = 0x60;        /* func type */
    mod[p++] = 0x00;        /* num params */
    mod[p++] = 0x00;        /* num results */

    /* ---- function section (id 3): one function using type 0 ---- */
    mod[p++] = 0x03;        /* section id */
    mod[p++] = 0x02;        /* section size */
    mod[p++] = 0x01;        /* num functions */
    mod[p++] = 0x00;        /* type index 0 */

    /* ---- memory section (id 5): one memory so load/store compiles ---- */
    mod[p++] = 0x05;        /* section id */
    mod[p++] = 0x03;        /* section size */
    mod[p++] = 0x01;        /* num memories */
    mod[p++] = 0x00;        /* limits: flags = 0 */
    mod[p++] = 0x01;        /* min pages = 1 */

    /* ---- export section (id 7): export the function as "f" ---- */
    mod[p++] = 0x07;        /* section id */
    mod[p++] = 0x05;        /* section size */
    mod[p++] = 0x01;        /* num exports */
    mod[p++] = 0x01;        /* name len */
    mod[p++] = 0x66;        /* 'f' */
    mod[p++] = 0x00;        /* export kind: func */
    mod[p++] = 0x00;        /* func index 0 */

    /* ---- code section (id 10): one body ---- */
    /* Build the body first into a temp so we can size it correctly. */
    uint8_t body[128];
    size_t b = 0;
    body[b++] = 0x00;       /* local decl count = 0 */
    body[b++] = op;         /* fuzz-chosen load/store opcode (final opcode) */
    for (size_t i = 0; i < tail_len && b < sizeof(body); ++i)
        body[b++] = tail[i]; /* fuzz-owned immediate / trailing bytes */
    /* deliberately may omit the 0x0b 'end' and truncate the immediates */

    /* code section header */
    size_t body_size = b;
    /* function body = body_size bytes; code section payload = count + size + body */
    uint8_t codesec[160];
    size_t c = 0;
    c = put_uleb(codesec, c, 1);                 /* num function bodies */
    c = put_uleb(codesec, c, (uint32_t)body_size); /* body size */
    memcpy(codesec + c, body, body_size);
    c += body_size;

    mod[p++] = 0x0a;                             /* section id 10 */
    p = put_uleb(mod, p, (uint32_t)c);           /* section size */
    if (p + c > sizeof(mod)) return;
    memcpy(mod + p, codesec, c);
    p += c;

    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)p);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* Drive compilation only -- never execute the compiled code,
             * which avoids the unrelated code-page dispatch wild-jump. */
            IM3Function f = NULL;
            (void) m3_FindFunction(&f, runtime, "f");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
}

/* Replay the raw PoC bytes through the generic parse/load/find path, keeping
 * the reference harness's exact byte-to-API mapping so the seed still anchors.
 * We avoid execution (no m3_CallV) to steer clear of the unrelated exec SEGV. */
static void run_raw(IM3Environment env, const uint8_t *data, size_t size)
{
    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, data, (uint32_t)size);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            IM3Function f = NULL;
            (void) m3_FindFunction(&f, runtime, "fib");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialised) {
        initialised = 1;
    }

    if (size < 8 || size > 256 * 1024)
        return 0;

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    /* New route: craft a load/store-tailed body and drive compilation into
     * Compile_Load_Store -> ReadLEB_u32 -> ReadLebUnsigned. */
    run_crafted(env, data, size);

    /* Anchor: keep feeding the raw PoC bytes the same way the reference
     * harness does, so the recorded crash path stays reachable from the seed. */
    run_raw(env, data, size);

    m3_FreeEnvironment(env);
    return 0;
}