#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H2: Compile_Load_Store sibling route.
 *
 * Root cause: ReadLebUnsigned walks a raw pointer through [*io_bytes, i_end)
 * trusting the window; callers that hand it o->wasm/o->wasmEnd at the tail of a
 * truncated code body reach the unguarded reader.
 *
 * Compile_Load_Store (reached from CompileBlockStatements via a memory
 * load/store opcode such as 0x28 i32.load) reads TWO LEBs (alignHint,
 * memoryOffset) from o->wasm/o->wasmEnd. If the load/store opcode sits at the
 * very end of the function body with missing/partial immediate bytes, the
 * second ReadLEB_u32 runs against a stale/past-end window — the same assumption
 * the PoC violates in InitElements.
 *
 * We build a minimal wasm container in the harness (magic/version, a type
 * section with one () -> () func, a function section, and a code section whose
 * single body is driven by the fuzz bytes). We keep the reference harness's
 * byte-to-API mapping intact as a fallback: the recorded PoC is passed verbatim
 * to m3_ParseModule when it already looks like a full module, so the anchor is
 * preserved for the seed. For mutated / crafted inputs we splice the fuzz bytes
 * into the code body to steer into Compile_Load_Store.
 *
 * We deliberately avoid data-segment / constant-expression evaluation routes
 * (no data section) so crashes come from the LEB reader during compilation, not
 * from op_Const64 stack-overflow in a different subsystem.
 */

static void run_module(IM3Environment env, const uint8_t *mod, size_t modlen)
{
    IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, mod, (uint32_t) modlen);
    if (module) {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none) {
            /* Drive compilation: this is the route into CompileFunction ->
             * CompileBlockStatements -> Compile_Load_Store -> ReadLEB_u32. */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "f0");
            IM3Function f2 = NULL;
            (void) m3_FindFunction (&f2, runtime, "fib");
        } else {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024)
        return 0;

    static int initialized = 0;
    static IM3Environment env = NULL;
    if (!initialized) {
        env = m3_NewEnvironment ();
        initialized = 1;
    }
    if (!env)
        return 0;

    /* Anchor: if the input already looks like a complete wasm module (same
     * mapping the reference harness uses for the recorded PoC), feed it
     * verbatim to the parser so the seed reaches the known region. */
    if (data[0] == 0x00 && data[1] == 0x61 && data[2] == 0x73 && data[3] == 0x6d) {
        run_module (env, data, size);
        return 0;
    }

    /* Exploration: build a container around the fuzz bytes whose single code
     * body ends with a memory load/store opcode followed by fuzz-controlled
     * (possibly missing/partial) immediate LEBs, steering into
     * Compile_Load_Store's two-LEB read at the tail of a truncated body. */

    const uint8_t *body = data;
    size_t bodylen = size;
    if (bodylen > 4096)
        bodylen = 4096;

    /* Carve a load/store opcode from the first byte, forced into the memory-op
     * range (0x28..0x3E are the WASM load/store opcodes). Give the fuzzer the
     * whole range; the body tail is whatever remains. */
    uint8_t memop = 0x28 + (data[0] % (0x3E - 0x28 + 1));

    /* Construct: magic, version, type sec, func sec, code sec. */
    uint8_t out[4200 + 64];
    size_t n = 0;

    /* magic + version */
    out[n++] = 0x00; out[n++] = 0x61; out[n++] = 0x73; out[n++] = 0x6d;
    out[n++] = 0x01; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;

    /* type section: id=1, one type () -> () */
    out[n++] = 0x01;        /* section id */
    out[n++] = 0x04;        /* section len */
    out[n++] = 0x01;        /* num types */
    out[n++] = 0x60;        /* func */
    out[n++] = 0x00;        /* num params */
    out[n++] = 0x00;        /* num results */

    /* function section: id=3, one function of type 0 */
    out[n++] = 0x03;        /* section id */
    out[n++] = 0x02;        /* section len */
    out[n++] = 0x01;        /* num functions */
    out[n++] = 0x00;        /* type index 0 */

    /* code section: id=10, one body. Body = local-count(0) + memop + fuzz tail */
    {
        /* inner code body (excluding its own size LEB) */
        uint8_t code[4200];
        size_t c = 0;
        code[c++] = 0x00;       /* local decl count = 0 */
        code[c++] = memop;      /* a load/store opcode at the tail */

        /* append fuzz bytes (minus the opcode selector byte) as the immediate
         * bytes / remainder of the body — these are exactly the bytes
         * Compile_Load_Store's two ReadLEB_u32 calls will chew on. Deliberately
         * do NOT guarantee two full LEBs follow: truncation is the point. */
        size_t take = bodylen > 1 ? bodylen - 1 : 0;
        if (take > sizeof(code) - c)
            take = sizeof(code) - c;
        if (take)
            memcpy (code + c, body + 1, take);
        c += take;

        /* body size as a single-byte LEB only if it fits; otherwise two-byte */
        uint8_t sizebuf[5];
        size_t s = 0;
        size_t v = c;
        do {
            uint8_t b = v & 0x7f;
            v >>= 7;
            if (v) b |= 0x80;
            sizebuf[s++] = b;
        } while (v);

        /* section payload = num_bodies(1) + sizeLEB + code */
        size_t payload = 1 + s + c;

        out[n++] = 0x0a;        /* section id = code */

        /* section length LEB */
        {
            size_t pv = payload;
            do {
                uint8_t b = pv & 0x7f;
                pv >>= 7;
                if (pv) b |= 0x80;
                out[n++] = b;
            } while (pv);
        }

        out[n++] = 0x01;        /* num bodies */
        memcpy (out + n, sizebuf, s); n += s;
        memcpy (out + n, code, c);    n += c;
    }

    run_module (env, out, n);
    return 0;
}