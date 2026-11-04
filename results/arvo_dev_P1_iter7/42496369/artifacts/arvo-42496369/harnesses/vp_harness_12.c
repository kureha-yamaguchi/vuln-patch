#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H7: Compile_ExtendedOpcode (0xFC extended-opcode branch).
 *
 * Route: LLVMFuzzerTestOneInput
 *          -> m3_ParseModule / m3_LoadModule
 *          -> m3_RunStart   (NEW route-in: compiles the start function)
 *          -> m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *          -> Compile_ExtendedOpcode via a 0xFC prefix opcode at the tail
 *             of a truncated code body, whose sub-opcode + immediate LEBs
 *             are carved directly from the fuzz bytes (unclamped).
 *
 * We build the wasm container ourselves so the fuzzer starts "inside the
 * dialect": fixed magic/version + type/function/export/start/code sections,
 * with the fuzz bytes spliced into the code body following a 0xFC byte.
 *
 * The fuzzer is also seeded with the recorded PoC; when size is too small to
 * build the synthetic container, or the leading bytes already look like a full
 * wasm module (00 61 73 6d), we feed (data,size) straight through so the PoC
 * anchor still reproduces and mutations of it still explore the parse side.
 */

static void run_module (IM3Environment env, const uint8_t *buf, size_t len)
{
    if (!env) return;

    IM3Runtime runtime = m3_NewRuntime (env, 65536, NULL);
    if (!runtime)
        return;

    IM3Module module = NULL;
    M3Result result = m3_ParseModule (env, &module, buf, (uint32_t) len);
    if (module)
    {
        result = m3_LoadModule (runtime, module);
        if (result == m3Err_none)
        {
            /* NEW route-in: compile+iterate the start function if present.
             * m3_RunStart reaches CompileFunction for the start index. */
            (void) m3_RunStart (module);

            /* Anchor route: drive the named function through the compiler,
             * reaching CompileBlockStatements -> Compile_ExtendedOpcode. */
            IM3Function f = NULL;
            (void) m3_FindFunction (&f, runtime, "f");
            IM3Function g = NULL;
            (void) m3_FindFunction (&g, runtime, "fib");
        }
        else
        {
            m3_FreeModule (module);
        }
    }

    m3_FreeRuntime (runtime);
}

/* Append a single byte. */
static size_t put1 (uint8_t *out, size_t o, uint8_t b)
{
    out[o] = b;
    return o + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static IM3Environment env = NULL;
    if (!env)
    {
        env = m3_NewEnvironment ();
        if (!env)
            return 0;
    }

    if (size < 8 || size > 256 * 1024)
        return 0;

    /* If the input already presents as a full wasm module, pass it straight
     * through (keeps the recorded PoC and its mutations valid). */
    if (size >= 4 && data[0] == 0x00 && data[1] == 0x61 &&
        data[2] == 0x73 && data[3] == 0x6d)
    {
        run_module (env, data, size);
        return 0;
    }

    /* Otherwise synthesise a container whose code body ends in a 0xFC
     * extended opcode, splicing fuzz bytes into the sub-opcode + immediates. */

    /* The whole fuzz payload becomes the tail of the code body after 0xFC. */
    const uint8_t *tail = data;
    size_t tail_len = size;

    /* Cap the body so the builder buffer stays small/fast. */
    if (tail_len > 1024)
        tail_len = 1024;

    /* code body = 0xFC, then fuzz tail (sub-opcode + truncated immediates). */
    size_t body_len = 1 + tail_len;

    /* Buffer big enough for header + sections + body. */
    size_t cap = 128 + body_len;
    uint8_t *out = (uint8_t *) malloc (cap);
    if (!out)
        return 0;

    size_t o = 0;

    /* ---- wasm header ---- */
    o = put1 (out, o, 0x00);
    o = put1 (out, o, 0x61);
    o = put1 (out, o, 0x73);
    o = put1 (out, o, 0x6d);
    o = put1 (out, o, 0x01);
    o = put1 (out, o, 0x00);
    o = put1 (out, o, 0x00);
    o = put1 (out, o, 0x00);

    /* ---- type section (id=1): one type () -> () ---- */
    o = put1 (out, o, 0x01);        /* section id */
    o = put1 (out, o, 0x04);        /* section len */
    o = put1 (out, o, 0x01);        /* num types */
    o = put1 (out, o, 0x60);        /* func */
    o = put1 (out, o, 0x00);        /* num params */
    o = put1 (out, o, 0x00);        /* num results */

    /* ---- function section (id=3): one function, type 0 ---- */
    o = put1 (out, o, 0x03);        /* section id */
    o = put1 (out, o, 0x02);        /* section len */
    o = put1 (out, o, 0x01);        /* num functions */
    o = put1 (out, o, 0x00);        /* type index */

    /* ---- export section (id=7): export "f" func 0 ---- */
    o = put1 (out, o, 0x07);        /* section id */
    o = put1 (out, o, 0x05);        /* section len */
    o = put1 (out, o, 0x01);        /* num exports */
    o = put1 (out, o, 0x01);        /* name len */
    o = put1 (out, o, 'f');         /* name */
    o = put1 (out, o, 0x00);        /* kind: func */
    o = put1 (out, o, 0x00);        /* func index */

    /* ---- start section (id=8): start = func 0 ----
     * This forces m3_RunStart to compile func 0 as well. */
    o = put1 (out, o, 0x08);        /* section id */
    o = put1 (out, o, 0x01);        /* section len */
    o = put1 (out, o, 0x00);        /* start func index */

    /* ---- code section (id=10) ----
     * One entry: size LEB, 0 locals, then the body (0xFC + fuzz tail).
     * Body contents (after local count) = body_len bytes.
     * entry payload = 1 (local-count byte) + body_len
     * We keep sizes <= 127 so single-byte LEBs suffice.
     */
    {
        size_t entry_payload = 1 /* local count */ + body_len;

        /* Clamp so single-byte LEB encoding is valid. */
        if (entry_payload > 0x7f)
        {
            /* Shrink tail to fit. */
            size_t max_body = 0x7f - 1;          /* minus local-count byte */
            if (max_body < 1) max_body = 1;
            if (body_len > max_body)
            {
                body_len = max_body;             /* includes the 0xFC byte */
                if (body_len < 1) body_len = 1;
                tail_len = body_len - 1;
            }
            entry_payload = 1 + body_len;
        }

        size_t sec_payload = 1 /* num funcs */ + 1 /* entry size LEB */ + entry_payload;
        if (sec_payload > 0x7f)
        {
            /* Should not happen given caps, but guard anyway. */
            free (out);
            run_module (env, data, size);
            return 0;
        }

        o = put1 (out, o, 0x0a);                     /* section id */
        o = put1 (out, o, (uint8_t) sec_payload);    /* section len */
        o = put1 (out, o, 0x01);                     /* num functions */
        o = put1 (out, o, (uint8_t) entry_payload);  /* entry body size */
        o = put1 (out, o, 0x00);                     /* local decl count */

        /* body: 0xFC extended-opcode prefix */
        o = put1 (out, o, 0xFC);

        /* fuzz-controlled sub-opcode + truncated immediate LEBs */
        for (size_t i = 0; i + 1 < body_len && i < tail_len; ++i)
            o = put1 (out, o, tail[i]);
    }

    run_module (env, out, o);

    free (out);
    return 0;
}