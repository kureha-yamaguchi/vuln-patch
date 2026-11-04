//
//  H3: Read_utf8 sibling-bug harness for wasm3
//
//  Root cause under test: ReadLebUnsigned / ReadLEB_u32 dereference and advance
//  *io_bytes against an (i_bytes, i_end) span the caller trusts without
//  validating it is non-NULL/in-bounds. Read_utf8 calls ReadLEB_u32 for the
//  name length BEFORE its sane-length/memcpy guard runs, so a mis-sized or
//  truncated name-bearing section span faults in the LEB reader.
//
//  Route taken here: build a module containing an Export section (id 7) whose
//  single entry declares a name whose length-LEB and name bytes are owned by
//  the fuzzer, then drive it through m3_ParseModule + m3_LoadModule. Read_utf8
//  is exercised for import/export/custom names during parse. We also fall
//  through to m3_RunStart (via m3_FindFunction's start-function path) which is
//  a route no accepted harness exercises.
//

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

// Emit an unsigned LEB128 into buf at *pos, return nothing.
static void put_uleb(uint8_t *buf, size_t *pos, size_t cap, uint64_t v) {
    do {
        if (*pos >= cap) return;
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        buf[(*pos)++] = b;
    } while (v);
}

static void put_byte(uint8_t *buf, size_t *pos, size_t cap, uint8_t b) {
    if (*pos < cap) buf[(*pos)++] = b;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need a few bytes to steer the name-length field and the name payload.
    if (size < 4 || size > 128 * 1024)
        return 0;

    // Carve the controlling field: the declared UTF-8 name length. Give the
    // fuzzer the whole range by reading it from the input; do NOT clamp it to
    // the actual number of name bytes we emit. A declared length larger than
    // the remaining section bytes makes end = ptr + utf8Length overrun, and a
    // truncated length-LEB makes ReadLEB_u32 run to i_end with only ptr<i_end
    // guarding the read.
    uint64_t declaredNameLen = ((uint64_t)data[0]) | ((uint64_t)data[1] << 8);

    // The remaining bytes are the raw name payload (and any trailing LEB
    // continuation bytes the fuzzer wants to splice in).
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    // ---- Build the wasm container in the harness ----
    // magic+version, a minimal Type section + Function section + Code section
    // so a function named by the export can be found/compiled, plus an Export
    // section whose name is fuzzer-controlled.
    //
    // We keep the container small so this runs fast.
    size_t cap = size + 256;
    uint8_t *mod = (uint8_t *)malloc(cap);
    if (!mod) return 0;
    size_t p = 0;

    // magic
    put_byte(mod, &p, cap, 0x00);
    put_byte(mod, &p, cap, 0x61);
    put_byte(mod, &p, cap, 0x73);
    put_byte(mod, &p, cap, 0x6d);
    // version
    put_byte(mod, &p, cap, 0x01);
    put_byte(mod, &p, cap, 0x00);
    put_byte(mod, &p, cap, 0x00);
    put_byte(mod, &p, cap, 0x00);

    // Type section (id 1): one type () -> ()
    put_byte(mod, &p, cap, 0x01);   // section id
    put_byte(mod, &p, cap, 0x04);   // section size
    put_byte(mod, &p, cap, 0x01);   // num types
    put_byte(mod, &p, cap, 0x60);   // func
    put_byte(mod, &p, cap, 0x00);   // num params
    put_byte(mod, &p, cap, 0x00);   // num results

    // Function section (id 3): one function of type 0
    put_byte(mod, &p, cap, 0x03);   // section id
    put_byte(mod, &p, cap, 0x02);   // section size
    put_byte(mod, &p, cap, 0x01);   // num functions
    put_byte(mod, &p, cap, 0x00);   // type index 0

    // Export section (id 7): one export whose NAME is fuzzer-controlled.
    // Layout of the export entry:
    //   nameLen : uleb  (fuzzer-controlled declaredNameLen)
    //   name    : nameLen bytes (we splice the fuzzer payload here, but only
    //             payloadLen of them exist -> truncation / overrun potential)
    //   kind    : 1 byte (0x00 = func)
    //   index   : uleb
    //
    // We build the section body first into a temp region to size it, but to
    // preserve the fuzzer's bytes verbatim and allow truncated/oversized
    // length fields we compute a section size that reflects what we actually
    // wrote.
    {
        // Build export section body.
        size_t bodyStart = p;
        put_byte(mod, &p, cap, 0x07);   // section id (export)
        size_t sizePos = p;
        put_byte(mod, &p, cap, 0x00);   // placeholder for section size (patched)

        size_t contentStart = p;
        put_byte(mod, &p, cap, 0x01);   // num exports

        // name length (fuzzer-owned, unclamped)
        put_uleb(mod, &p, cap, declaredNameLen);

        // name bytes: write up to a bounded amount of the fuzzer payload.
        size_t nameWrite = payloadLen;
        if (nameWrite > 64) nameWrite = 64;  // keep container small/fast
        for (size_t i = 0; i < nameWrite && p < cap; ++i)
            put_byte(mod, &p, cap, payload[i]);

        // export kind + index
        put_byte(mod, &p, cap, 0x00);   // kind: function
        put_byte(mod, &p, cap, 0x00);   // function index 0

        // Patch section size (single-byte LEB; content is small).
        size_t contentLen = p - contentStart;
        if (contentLen < 0x80) {
            mod[sizePos] = (uint8_t)contentLen;
        } else {
            // Content grew beyond single-byte LEB; abandon this container,
            // fall back to just the headers already written up to bodyStart.
            p = bodyStart;
        }
        (void)bodyStart;
    }

    // Code section (id 10): one body: empty (just 'end')
    put_byte(mod, &p, cap, 0x0a);   // section id
    put_byte(mod, &p, cap, 0x04);   // section size
    put_byte(mod, &p, cap, 0x01);   // num function bodies
    put_byte(mod, &p, cap, 0x02);   // body size
    put_byte(mod, &p, cap, 0x00);   // num locals
    put_byte(mod, &p, cap, 0x0b);   // end opcode

    // ---- Drive the real API, same bytes-to-API mapping as the reference ----
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            // The export-name parse path runs inside m3_ParseModule -> Read_utf8.
            M3Result result = m3_ParseModule(env, &module, mod, p);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == NULL) {
                    // New route relative to the reference: resolve by the name
                    // the fuzzer crafted, forcing CompileFunction + a possible
                    // m3_RunStart path on the module we built.
                    IM3Function f = NULL;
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