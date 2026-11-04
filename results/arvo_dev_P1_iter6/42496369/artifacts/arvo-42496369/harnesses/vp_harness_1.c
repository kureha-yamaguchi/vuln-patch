#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H2: ParseSection_Element.
 *
 * Root cause: ReadLebUnsigned advances/dereferences a bytes_t cursor trusting
 * that (cursor, i_end) bracket a live in-bounds range. ParseSection_Element
 * stores elementSection=i_bytes / elementSectionEnd=i_end and a numSegments
 * count read as a LEB, WITHOUT validating that the segment bodies actually fit
 * between i_bytes and i_end. A numSegments that is large relative to the real
 * remaining bytes (or trailing LEB bytes that walk the cursor past i_end during
 * decode) propagates an inconsistent range that InitElements later dereferences
 * out of bounds.
 *
 * Direct route: build a minimal-but-valid module container in the harness
 * (magic + version), emit a Type section and a Function section so the module
 * is well formed enough to be loaded, then splice the fuzz bytes into the
 * Element section (id 0x09) body. The fuzzer owns the Element section length,
 * the LEB numSegments field, and every trailing byte. We then drive
 * m3_ParseModule (reaches ParseSection_Element directly) followed by
 * m3_LoadModule (reaches InitElements -> ReadLEB_u32 -> ReadLebUnsigned over
 * the stored, possibly-inconsistent range).
 *
 * The first bytes of the PoC are a valid wasm header, so the recorded seed
 * remains meaningful; mutations of its tail flow straight into the element
 * section controlling fields.
 */

/* Emit a single-byte LEB (values < 0x80) or a raw byte range. */
static size_t put(uint8_t *buf, size_t pos, const uint8_t *src, size_t n) {
    memcpy(buf + pos, src, n);
    return pos + n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        inited = 1; /* wasm3 has no global init to call; env is per-input */
    }

    if (size < 4) return 0;
    if (size > 128 * 1024) return 0;

    /*
     * Build the module. Layout:
     *   magic (4) + version (4)
     *   Type section    (id 1): 1 type: () -> ()
     *   Function section(id 3): 1 func, type 0
     *   Element section (id 9): length = (size of fuzz tail), body = fuzz tail
     *   Code section    (id 10): 1 body: minimal "end" function
     *
     * The Element section body is entirely fuzz-controlled, so numSegments and
     * all trailing LEB bytes come straight from (data, size).
     */

    /* Element section body = all of the fuzz input (the controlling field is
       the first LEB in it = numSegments). */
    const uint8_t *elem = data;
    size_t elem_len = size;

    /* Cap element section length to what fits in a single LEB byte in the
       container header; if too big, truncate (fuzzer still owns the content). */
    if (elem_len > 0x7f) {
        elem_len = 0x7f;
    }

    uint8_t module[256 + 0x80];
    size_t p = 0;

    /* magic + version */
    static const uint8_t header[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    p = put(module, p, header, sizeof(header));

    /* Type section: id=1, len, count=1, func(0x60), nparams=0, nresults=0 */
    static const uint8_t type_sec[] = {
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00
    };
    p = put(module, p, type_sec, sizeof(type_sec));

    /* Function section: id=3, len=2, count=1, typeidx=0 */
    static const uint8_t func_sec[] = {
        0x03, 0x02, 0x01, 0x00
    };
    p = put(module, p, func_sec, sizeof(func_sec));

    /* Element section: id=9, len=elem_len, body=fuzz bytes */
    module[p++] = 0x09;
    module[p++] = (uint8_t)elem_len;
    p = put(module, p, elem, elem_len);

    /* Code section: id=10, len=4, count=1, bodysize=2, locals=0, end(0x0b) */
    static const uint8_t code_sec[] = {
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b
    };
    p = put(module, p, code_sec, sizeof(code_sec));

    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module_obj = NULL;
    M3Result result = m3_ParseModule(env, &module_obj, module, (uint32_t)p);

    if (module_obj) {
        /* m3_LoadModule -> InitElements iterates numElementSegments times
           reading LEB_u32 from the stored elementSection/elementSectionEnd
           range: the H2 sibling site. */
        result = m3_LoadModule(runtime, module_obj);
        if (result != m3Err_none) {
            /* ownership returns to us on load failure */
            m3_FreeModule(module_obj);
        } else {
            /* Also drive the compile path for completeness; runtime owns
               module_obj now, do not free it. */
            IM3Function f = NULL;
            (void)m3_FindFunction(&f, runtime, "fib");
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);

    return 0;
}