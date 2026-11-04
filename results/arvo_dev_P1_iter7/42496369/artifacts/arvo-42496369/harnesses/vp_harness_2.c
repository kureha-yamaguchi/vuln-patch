#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

// Append a raw byte to a growing buffer.
static void put_u8(uint8_t *buf, size_t *len, uint8_t b) {
    buf[(*len)++] = b;
}

// Append an unsigned LEB128 value.
static void put_uleb(uint8_t *buf, size_t *len, uint32_t v) {
    do {
        uint8_t byte = v & 0x7f;
        v >>= 7;
        if (v) byte |= 0x80;
        buf[(*len)++] = byte;
    } while (v);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need a few bytes to carve the br_table immediates from.
    if (size < 4 || size > 128 * 1024)
        return 0;

    // Carve the controlling field: targetCount for br_table.
    // Give libFuzzer the full range (no clamping to "safe" values).
    uint32_t targetCount =
        (uint32_t)data[0]       |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);

    const uint8_t *tail = data + 4;
    size_t tail_len = size - 4;

    // --- Build the WASM module container in-memory ---
    // Big enough for header + small sections + spliced tail.
    size_t cap = size + 256;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod)
        return 0;

    size_t n = 0;

    // Magic + version
    put_u8(mod, &n, 0x00);
    put_u8(mod, &n, 0x61);
    put_u8(mod, &n, 0x73);
    put_u8(mod, &n, 0x6d);
    put_u8(mod, &n, 0x01);
    put_u8(mod, &n, 0x00);
    put_u8(mod, &n, 0x00);
    put_u8(mod, &n, 0x00);

    // --- Type section (id 1): one type: () -> () ---
    // contents: count=1, form=0x60, nparams=0, nresults=0
    put_u8(mod, &n, 0x01);          // section id
    put_u8(mod, &n, 0x04);          // section size
    put_u8(mod, &n, 0x01);          // num types
    put_u8(mod, &n, 0x60);          // func form
    put_u8(mod, &n, 0x00);          // num params
    put_u8(mod, &n, 0x00);          // num results

    // --- Function section (id 3): one function, type 0 ---
    put_u8(mod, &n, 0x03);          // section id
    put_u8(mod, &n, 0x02);          // section size
    put_u8(mod, &n, 0x01);          // num functions
    put_u8(mod, &n, 0x00);          // type index 0

    // --- Export section (id 7): export func 0 as "fib" ---
    // so the reference-compatible m3_FindFunction(&f, rt, "fib") resolves it.
    put_u8(mod, &n, 0x07);          // section id
    put_u8(mod, &n, 0x07);          // section size
    put_u8(mod, &n, 0x01);          // num exports
    put_u8(mod, &n, 0x03);          // name length
    put_u8(mod, &n, 'f');
    put_u8(mod, &n, 'i');
    put_u8(mod, &n, 'b');
    put_u8(mod, &n, 0x00);          // export kind: func
    put_u8(mod, &n, 0x00);          // func index 0

    // --- Code section (id 10) ---
    // Build the single function body first, then prefix its size.
    // Body layout:
    //   local decl count = 0
    //   br_table opcode (0x0E)
    //   targetCount (ULEB, fuzzer-controlled)
    //   <fuzzed tail bytes used as target LEBs + default target>
    // We deliberately do NOT append a valid set of targets or an `end`,
    // so Compile_BranchTable reads targetCount+1 LEBs from a possibly
    // truncated o->wasm/o->wasmEnd window -> drives ReadLebUnsigned.
    uint8_t *body = (uint8_t *)malloc(tail_len + 32);
    if (!body) {
        free(mod);
        return 0;
    }
    size_t blen = 0;

    put_u8(body, &blen, 0x00);                   // local decl count
    put_u8(body, &blen, 0x0E);                   // br_table
    put_uleb(body, &blen, targetCount);          // targetCount (full range)

    // Splice fuzzed tail bytes directly as the subsequent target LEBs.
    if (tail_len) {
        memcpy(body + blen, tail, tail_len);
        blen += tail_len;
    }

    // Emit code section header: id, size, count, body_size, body
    // body_size LEB:
    uint8_t bodysize_leb[8];
    size_t bs = 0;
    put_uleb(bodysize_leb, &bs, (uint32_t)blen);

    // code section payload = count(1) + bodysize_leb + body
    size_t code_payload = 1 + bs + blen;
    uint8_t secsize_leb[8];
    size_t ss = 0;
    put_uleb(secsize_leb, &ss, (uint32_t)code_payload);

    put_u8(mod, &n, 0x0a);                        // section id (code)
    memcpy(mod + n, secsize_leb, ss); n += ss;    // section size
    put_u8(mod, &n, 0x01);                        // num function bodies
    memcpy(mod + n, bodysize_leb, bs); n += bs;   // body size
    memcpy(mod + n, body, blen); n += blen;       // body bytes

    free(body);

    // --- Drive the real public API: parse, load, then compile via FindFunction ---
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)n);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    IM3Function f = NULL;
                    // Triggers CompileFunction -> CompileBlockStatements ->
                    // Compile_BranchTable -> ReadLEB_u32 -> ReadLebUnsigned.
                    (void)m3_FindFunction(&f, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}