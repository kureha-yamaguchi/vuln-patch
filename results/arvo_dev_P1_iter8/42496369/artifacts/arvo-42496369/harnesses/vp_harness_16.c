//
//  H7 variant harness: drive a function body containing a br_table (0x0E)
//  opcode into Compile_BranchTable, which reads a target count and that many
//  LEB_u32 targets off o->wasm/o->wasmEnd via ReadLEB_u32 -> ReadLebUnsigned.
//  Root cause: ReadLebUnsigned advances/dereferences the code-span pointer
//  guarded only by `ptr < i_end`; a large declared target count over a short
//  body makes the repeated reads walk off the trusted span.
//
//  New route vs the accepted set:
//   - we build a wasm container IN THE HARNESS so the fuzzer starts inside the
//     "code section with a br_table body" dialect, and we drive the module
//     through m3_RunStart (not yet exercised) before/after m3_FindFunction so
//     that on a fixed build the new route keeps running.
//

#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// LEB128 unsigned append helper
static size_t put_uleb(uint8_t *out, uint64_t v) {
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    // Carve the controlling fields from the fuzz bytes:
    //  - br_table target count  (the loop-driven ReadLEB_u32 count)
    //  - the target bytes themselves (deliberately may be too few)
    // Give libFuzzer the whole range; do NOT clamp to a safe value.
    uint32_t brTargetCount =
        ((uint32_t)data[0])        |
        ((uint32_t)data[1] << 8)   |
        ((uint32_t)data[2] << 16)  |
        ((uint32_t)data[3] << 24);

    // Remainder is used as the raw tail of the function body (targets, default,
    // and any trailing opcodes). The fuzzer owns this payload.
    const uint8_t *tail = data + 4;
    size_t tailLen = size - 4;

    // --- Build a minimal wasm module with a function whose body is a block
    //     ending in a br_table opcode. The function is exported as "fib" so
    //     m3_FindFunction locates & compiles it. ---

    // Build the function body:
    //   block (void)      0x02 0x40
    //     br_table <count> <targets...> <default>   0x0E ...
    //   end               0x0B (may never be reached if body truncated)
    uint8_t body[512];
    size_t bp = 0;

    body[bp++] = 0x02;  // block
    body[bp++] = 0x40;  // void blocktype

    body[bp++] = 0x0E;  // br_table
    bp += put_uleb(body + bp, brTargetCount);

    // Splice fuzzer-controlled tail bytes as the target list / default /
    // trailing content. This may supply far fewer bytes than brTargetCount
    // demands, forcing Compile_BranchTable's loop of ReadLEB_u32 calls to run
    // against a short code span.
    {
        size_t room = sizeof(body) - bp;
        size_t take = tailLen < room ? tailLen : room;
        memcpy(body + bp, tail, take);
        bp += take;
    }

    // Function body wire format: size(uleb) || locals_count(uleb=0) || code
    uint8_t code[600];
    size_t cp = 0;
    uint8_t innerHdr[16];
    size_t innerLen = 0;
    innerLen += put_uleb(innerHdr + innerLen, 0); // local decl count = 0

    size_t funcPayloadLen = innerLen + bp;
    cp += put_uleb(code + cp, funcPayloadLen);   // body size
    memcpy(code + cp, innerHdr, innerLen); cp += innerLen;
    memcpy(code + cp, body, bp); cp += bp;

    // Assemble the full module.
    uint8_t mod[1024];
    size_t mp = 0;

    // magic + version
    static const uint8_t header[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(mod + mp, header, 8); mp += 8;

    // Type section (id 1): one type, () -> ()
    {
        uint8_t sec[8]; size_t sp = 0;
        sec[sp++] = 0x01;        // count of types
        sec[sp++] = 0x60;        // func form
        sec[sp++] = 0x00;        // num params
        sec[sp++] = 0x00;        // num results
        mod[mp++] = 0x01;        // section id
        mp += put_uleb(mod + mp, sp);
        memcpy(mod + mp, sec, sp); mp += sp;
    }

    // Function section (id 3): one function, type 0
    {
        uint8_t sec[4]; size_t sp = 0;
        sec[sp++] = 0x01;        // count
        sec[sp++] = 0x00;        // type index 0
        mod[mp++] = 0x03;
        mp += put_uleb(mod + mp, sp);
        memcpy(mod + mp, sec, sp); mp += sp;
    }

    // Export section (id 7): export func 0 as "fib"
    {
        uint8_t sec[16]; size_t sp = 0;
        sec[sp++] = 0x01;        // num exports
        sec[sp++] = 0x03;        // name length
        sec[sp++] = 'f';
        sec[sp++] = 'i';
        sec[sp++] = 'b';
        sec[sp++] = 0x00;        // kind: func
        sec[sp++] = 0x00;        // func index 0
        mod[mp++] = 0x07;
        mp += put_uleb(mod + mp, sp);
        memcpy(mod + mp, sec, sp); mp += sp;
    }

    // Code section (id 10): one function entry
    {
        uint8_t sec[700]; size_t sp = 0;
        sec[sp++] = 0x01;        // count of code entries
        memcpy(sec + sp, code, cp); sp += cp;
        mod[mp++] = 0x0a;
        mp += put_uleb(mod + mp, sp);
        if (mp + sp > sizeof(mod)) return 0;
        memcpy(mod + mp, sec, sp); mp += sp;
    }

    // --- Drive the real public API over the constructed module. ---
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, mod, mp);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                // New route: run the start function (no start here, but this
                // exercises m3_RunStart which can itself CompileFunction).
                (void)m3_RunStart(module);

                // Anchor: locate & compile "fib", driving CompileFunction ->
                // CompileBlockStatements -> Compile_BranchTable -> ReadLEB_u32.
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, "fib");
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}