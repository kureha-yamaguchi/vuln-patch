#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAX_WASM (256*1024)

/* Run one wasm blob through parse -> load -> find (compile). Never call,
 * never read results: we only want to drive the parse/compile LEB readers. */
static void run_blob(const uint8_t *buf, size_t len)
{
    IM3Environment env = m3_NewEnvironment();
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, len);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == 0) {
                IM3Function f = NULL;
                /* FindFunction triggers CompileFunction -> CompileBlockStatements
                 * -> Compile_BranchTable for any compiled function body. We try
                 * the reference name plus the name we embed in the synthetic
                 * module below. We deliberately do NOT call the function or read
                 * its results. */
                m3_FindFunction(&f, runtime, "fib");
                f = NULL;
                m3_FindFunction(&f, runtime, "f");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);
}

/* Build a minimal wasm module whose single exported function body contains a
 * br_table (0x0E) opcode, with targetCount and target entries carved from the
 * fuzz bytes. This routes directly into Compile_BranchTable's unguarded
 * ReadLEB_u32 loop: a large targetCount followed by truncated/absent target
 * LEBs walks o->wasm past o->wasmEnd. */
static void run_branchtable_variant(const uint8_t *data, size_t size)
{
    /* Carve the code-body bytes (the LEB-encoded targetCount + targets) from
     * the fuzz input. Give the fuzzer the whole range; do not clamp. */
    size_t bodyExtraLen = size;       /* raw fuzz bytes appended as br_table operands */
    if (bodyExtraLen > 4096) bodyExtraLen = 4096;

    /* Construct the function's code body:
     *   block (void)        0x02 0x40
     *     br_table ...       0x0E <fuzz operand bytes>
     *   end                 0x0B
     *   end                 0x0B
     * The br_table operand bytes come straight from the fuzz input so the
     * fuzzer owns targetCount and the target LEBs. */
    uint8_t innerBody[1 + 2 + 1 + 4096 + 2];
    size_t ip = 0;
    innerBody[ip++] = 0x02;           /* block */
    innerBody[ip++] = 0x40;           /* void blocktype */
    innerBody[ip++] = 0x0E;           /* br_table */
    if (bodyExtraLen) {
        memcpy(&innerBody[ip], data, bodyExtraLen);
        ip += bodyExtraLen;
    }
    innerBody[ip++] = 0x0B;           /* end block */
    innerBody[ip++] = 0x0B;           /* end function */
    size_t innerLen = ip;

    /* locals count = 0, then innerBody. Code entry = size LEB + content.
     * Keep sizes small enough to fit single-byte LEBs where possible; emit
     * multi-byte LEBs for larger lengths. */
    uint8_t funcContent[4096 + 16];
    size_t fc = 0;
    funcContent[fc++] = 0x00;         /* local decl count = 0 */
    memcpy(&funcContent[fc], innerBody, innerLen);
    fc += innerLen;
    size_t funcContentLen = fc;

    /* LEB-encode a u32 into out, return bytes written */
    #define EMIT_LEB(out, outlen, v) do {                       \
        uint32_t _v = (uint32_t)(v);                            \
        do {                                                    \
            uint8_t _b = _v & 0x7f; _v >>= 7;                   \
            if (_v) _b |= 0x80;                                 \
            (out)[(outlen)++] = _b;                             \
        } while (_v);                                           \
    } while (0)

    uint8_t module[8192];
    size_t m = 0;

    /* magic + version */
    module[m++] = 0x00; module[m++] = 0x61; module[m++] = 0x73; module[m++] = 0x6d;
    module[m++] = 0x01; module[m++] = 0x00; module[m++] = 0x00; module[m++] = 0x00;

    /* Type section (id 1): one type () -> () */
    module[m++] = 0x01;               /* section id */
    module[m++] = 0x04;               /* section len */
    module[m++] = 0x01;               /* 1 type */
    module[m++] = 0x60;               /* func */
    module[m++] = 0x00;               /* 0 params */
    module[m++] = 0x00;               /* 0 results */

    /* Function section (id 3): one function, type 0 */
    module[m++] = 0x03;
    module[m++] = 0x02;
    module[m++] = 0x01;               /* 1 function */
    module[m++] = 0x00;               /* type index 0 */

    /* Export section (id 7): export "f" func 0 */
    module[m++] = 0x07;
    module[m++] = 0x05;               /* section len */
    module[m++] = 0x01;               /* 1 export */
    module[m++] = 0x01;               /* name len 1 */
    module[m++] = 0x66;               /* 'f' */
    module[m++] = 0x00;               /* kind func */
    module[m++] = 0x00;               /* func index 0 */

    /* Code section (id 10): one function body */
    {
        /* body entry = LEB(funcContentLen) + funcContent */
        uint8_t entry[8192];
        size_t e = 0;
        EMIT_LEB(entry, e, funcContentLen);
        memcpy(&entry[e], funcContent, funcContentLen);
        e += funcContentLen;
        size_t entryLen = e;

        /* section payload = count(1) + entry */
        uint8_t payload[8192];
        size_t p = 0;
        payload[p++] = 0x01;          /* 1 body */
        memcpy(&payload[p], entry, entryLen);
        p += entryLen;
        size_t payloadLen = p;

        if (m + 1 + 5 + payloadLen >= sizeof(module)) return;

        module[m++] = 0x0A;           /* code section id */
        EMIT_LEB(module, m, payloadLen);
        memcpy(&module[m], payload, payloadLen);
        m += payloadLen;
    }

    #undef EMIT_LEB

    run_blob(module, m);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Match the reference harness's size gate exactly so the recorded PoC is
     * treated identically. */
    if (size < 8 || size > MAX_WASM) {
        return 0;
    }

    /* ANCHOR: feed the raw fuzz bytes to the parse/load/find pipeline exactly
     * as the reference harness does. This keeps the recorded PoC valid as a
     * seed and reaches the InitElements / compile LEB readers unchanged. */
    run_blob(data, size);

    /* EXPLORE: open a new route into Compile_BranchTable by constructing a
     * module whose function body is a br_table with a fuzz-controlled
     * targetCount and (possibly truncated) target LEBs. The br_table reader
     * loop in Compile_BranchTable makes the same unguarded-pointer assumption
     * as the crash site: ReadLEB_u32 over o->wasm/o->wasmEnd with no re-check.
     * This is driven on BOTH vulnerable and fixed builds. */
    run_branchtable_variant(data, size);

    return 0;
}