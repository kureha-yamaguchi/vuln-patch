#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Host stub used to satisfy imports linked through m3_LinkRawFunction.
   It never touches the stack/memory and just returns success. */
#ifdef m3ApiRawFunction
static m3ApiRawFunction(fz_stub)
{
    return m3Err_none;
}
#else
static const void * fz_stub (IM3Runtime, IM3ImportContext ctx, uint64_t *sp, void *mem) { (void)sp; (void)mem; return 0; }
#endif

/* LEB128 unsigned writer into a growable byte buffer. */
static void put_byte (uint8_t **p, size_t *cap, size_t *len, uint8_t b)
{
    if (*len + 1 > *cap) {
        size_t ncap = (*cap ? *cap * 2 : 64);
        uint8_t *n = (uint8_t *) realloc (*p, ncap);
        if (!n) return;
        *p = n; *cap = ncap;
    }
    (*p)[(*len)++] = b;
}

static void put_bytes (uint8_t **p, size_t *cap, size_t *len, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; ++i) put_byte (p, cap, len, src[i]);
}

static void put_uleb (uint8_t **p, size_t *cap, size_t *len, uint32_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        put_byte (p, cap, len, b);
    } while (v);
}

/*
 * H8: Read_utf8 route.
 *
 * We build a wasm module that reaches the Import-section parser, which calls
 * Read_utf8 for both the module name and the field name of every import entry.
 * Read_utf8 -> ReadLEB_u32 -> ReadLebUnsigned reads a utf8Length LEB from the
 * shared (i_bytes, i_end) cursor; the sibling bug lives in whether the stored
 * section end is a valid upper bound and whether the name-length LEB leaves the
 * cursor inconsistent with remaining bytes.
 *
 * The fuzzer OWNS the import-section body bytes (numImports, name lengths, name
 * bytes, kind/type fields) so it can drive name-length LEBs that are
 * inconsistent with the declared section size and with the real buffer end.
 */
int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256 * 1024)
        return 0;

    /* Carve: first byte = declared import count (0..255), rest = raw section
       body bytes that the fuzzer controls (name LEBs, names, kinds). */
    uint32_t declaredImports = data[0];
    const uint8_t *body = data + 1;
    size_t bodyLen = size - 1;

    uint8_t *mod = NULL;
    size_t cap = 0, len = 0;

    /* wasm magic + version */
    static const uint8_t header[8] = { 0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00 };
    put_bytes (&mod, &cap, &len, header, sizeof header);

    /* ---- Type section (id 1): one type () -> () so a later function can refer ---- */
    {
        uint8_t ts[] = { 0x60, 0x00, 0x00 }; /* func form, 0 params, 0 results */
        put_byte (&mod, &cap, &len, 0x01);              /* section id = Type */
        /* contents: count=1 then ts */
        uint8_t *tmp = NULL; size_t tcap = 0, tlen = 0;
        put_uleb (&tmp, &tcap, &tlen, 1);
        put_bytes (&tmp, &tcap, &tlen, ts, sizeof ts);
        put_uleb (&mod, &cap, &len, (uint32_t) tlen);   /* section size */
        put_bytes (&mod, &cap, &len, tmp, tlen);
        free (tmp);
    }

    /* ---- Import section (id 2): fuzzer-controlled body ---- */
    {
        uint8_t *tmp = NULL; size_t tcap = 0, tlen = 0;

        /* numImports declared by the fuzzer (NOT clamped to the real count).
           A mismatch between this count and the actual number of complete
           entries present in the body is exactly the inconsistency Read_utf8
           and its cursor assume cannot happen. */
        put_uleb (&tmp, &tcap, &tlen, declaredImports);

        /* Splice the fuzzer-owned bytes verbatim as the import entries.
           These bytes encode module-name-length LEBs, module name bytes,
           field-name-length LEBs, field name bytes, import kind and type -
           all of which flow into Read_utf8 / ReadLEB_u32 against the section
           end pointer. */
        put_bytes (&tmp, &tcap, &tlen, body, bodyLen);

        put_byte (&mod, &cap, &len, 0x02);              /* section id = Import */
        put_uleb (&mod, &cap, &len, (uint32_t) tlen);   /* section size */
        put_bytes (&mod, &cap, &len, tmp, tlen);
        free (tmp);
    }

    if (!mod) return 0;

    /* Drive the library: parse (which reaches ParseSection_Import -> Read_utf8),
       then load, then attempt compilation via FindFunction - exercising both the
       parse-time name-reading route (the new H8 route) and the known compile
       route, in that order, so on a fixed build the whole thing runs. */
    IM3Environment env = m3_NewEnvironment ();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime (env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule (env, &module, mod, (uint32_t) len);
            if (module) {
                result = m3_LoadModule (runtime, module);
                if (result == m3Err_none) {
                    IM3Function f = NULL;
                    (void) m3_FindFunction (&f, runtime, "fib");
                } else {
                    m3_FreeModule (module);
                }
            }
            m3_FreeRuntime (runtime);
        }
        m3_FreeEnvironment (env);
    }

    free (mod);
    return 0;
}