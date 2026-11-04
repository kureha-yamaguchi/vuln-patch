#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H3: Read_utf8 sibling of the ReadLebUnsigned root cause.
 *
 * Root cause: ReadLEB_u32 (and thus ReadLebUnsigned) advances/dereferences
 * *io_bytes with only the loose `ptr < i_end` guard, trusting the section
 * span handed down by the parser. Read_utf8 is a PARALLEL caller: it reads a
 * utf8Length via ReadLEB_u32 over a name's byte span, then forms end = ptr +
 * utf8Length. The LEB read happens BEFORE any sanity check, so a bogus /
 * truncated name span faults in the same helper.
 *
 * New route: we synthesize an Export section (id 0x07) in the harness so that
 * m3_ParseModule walks ParseSection_Export -> Read_utf8 over an export name
 * whose length LEB and name bytes are owned by the fuzzer. No accepted harness
 * shapes an export-section container; this steers the parser into Read_utf8
 * instead of the type/code sections the existing set exercises.
 *
 * We keep the recorded-PoC bytes-to-API mapping (data passed straight to
 * m3_ParseModule) for the tail of the harness so the PoC remains a valid seed,
 * and we drive the parsed module further (LoadModule + FindFunction) so on the
 * fixed build the whole thing runs and the fuzzer explores onward.
 */

#define MAX_WASM (256 * 1024)

/* Append one LEB128-unsigned u32 (minimal encoding). */
static size_t put_uleb(uint8_t *b, size_t o, uint32_t v)
{
    do {
        uint8_t byte = v & 0x7f;
        v >>= 7;
        if (v) byte |= 0x80;
        b[o++] = byte;
    } while (v);
    return o;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAX_WASM)
        return 0;

    static int inited = 0;
    static IM3Environment env = NULL;
    if (!inited) {
        env = m3_NewEnvironment();
        inited = 1;
    }
    if (!env)
        return 0;

    /*
     * Carve controlling fields from the fuzz bytes:
     *   byte[0]        -> number of export entries declared (count the parser
     *                     will trust and loop over, calling Read_utf8 each time)
     *   remaining data -> raw bytes forming the name-length LEB and name body,
     *                     deliberately NOT clamped so truncation / overlong
     *                     lengths reach ReadLEB_u32/Read_utf8 unguarded.
     */
    uint32_t numExports = (uint32_t)(data[0] & 0x0f); /* keep loop bounded-ish */
    if (numExports == 0)
        numExports = 1;

    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Build a wasm module with a minimal Type/Function/Code skeleton plus a
     * fuzzer-controlled Export section so ParseSection_Export -> Read_utf8 runs
     * over a truncated/overlong name span. */
    static uint8_t mod[MAX_WASM + 64];
    size_t o = 0;

    /* magic + version */
    mod[o++] = 0x00; mod[o++] = 0x61; mod[o++] = 0x73; mod[o++] = 0x6d;
    mod[o++] = 0x01; mod[o++] = 0x00; mod[o++] = 0x00; mod[o++] = 0x00;

    /* Type section (id 1): one type () -> () */
    mod[o++] = 0x01;        /* section id */
    mod[o++] = 0x04;        /* section size */
    mod[o++] = 0x01;        /* num types */
    mod[o++] = 0x60;        /* func */
    mod[o++] = 0x00;        /* num params */
    mod[o++] = 0x00;        /* num results */

    /* Function section (id 3): one function of type 0 */
    mod[o++] = 0x03;
    mod[o++] = 0x02;
    mod[o++] = 0x01;        /* num funcs */
    mod[o++] = 0x00;        /* type index */

    /*
     * Export section (id 7): the interesting part.
     * The entries are formed from fuzzer bytes. For each declared entry we emit
     * the fuzzer-owned name-length LEB + name bytes directly, then a trivial
     * kind+index so that if the parser DOES survive the name read it keeps going.
     * We splice the fuzz bytes raw into the per-entry name length field so a
     * truncated/overlong length drives Read_utf8's ReadLEB_u32 past the span.
     */
    {
        /* Reserve room: we compute the body first into a temp region at o+2
           then back-fill the section size as a single uleb byte region. */
        size_t sec_id_pos = o;
        mod[o++] = 0x07;                 /* export section id */

        /* Build section body into a scratch starting after a size placeholder.
           We use a 1-byte size slot; if the body overflows 127 we still write a
           multi-byte size, so compute the body separately. */
        static uint8_t body[MAX_WASM + 32];
        size_t bo = 0;

        bo = put_uleb(body, bo, numExports);

        size_t pi = 0;
        for (uint32_t e = 0; e < numExports && bo < sizeof(body) - 8; ++e) {
            /* Pull a name-length byte-stream straight from the fuzzer. We copy a
               chunk of payload raw: the first byte(s) become the LEB name length
               (unvalidated), the rest become whatever follows. This is exactly
               the truncated/overlong name scenario Read_utf8 trusts. */
            if (pi < payload_len) {
                /* grab up to 5 raw bytes as the length LEB */
                size_t take = payload_len - pi;
                if (take > 5) take = 5;
                for (size_t k = 0; k < take && bo < sizeof(body) - 2; ++k)
                    body[bo++] = payload[pi++];
            } else {
                /* no bytes left: declare a huge length over nothing -> span walk */
                bo = put_uleb(body, bo, 0x7fffffffu);
            }

            /* name body bytes (may be far shorter than declared length) */
            if (pi < payload_len) {
                size_t take = payload_len - pi;
                if (take > 4) take = 4;
                for (size_t k = 0; k < take && bo < sizeof(body) - 2; ++k)
                    body[bo++] = payload[pi++];
            }

            /* export kind (0 = func) + index 0 */
            if (bo < sizeof(body) - 2) { body[bo++] = 0x00; body[bo++] = 0x00; }
        }

        /* section size as uleb, then body */
        o = put_uleb(mod, o, (uint32_t)bo);
        if (o + bo < sizeof(mod)) {
            for (size_t k = 0; k < bo; ++k)
                mod[o++] = body[k];
        }
        (void)sec_id_pos;
    }

    /* Code section (id 10): one body, just `end` */
    if (o + 6 < sizeof(mod)) {
        mod[o++] = 0x0a;    /* code section id */
        mod[o++] = 0x04;    /* section size */
        mod[o++] = 0x01;    /* num bodies */
        mod[o++] = 0x02;    /* body size */
        mod[o++] = 0x00;    /* local decl count */
        mod[o++] = 0x0b;    /* end */
    }

    /* ---- Route A: the synthesized export-section module (new route) ---- */
    {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, mod, o);
            if (module) {
                if (r == m3Err_none) {
                    r = m3_LoadModule(runtime, module);
                    if (r == m3Err_none) {
                        IM3Function f = NULL;
                        m3_FindFunction(&f, runtime, "fib");
                    } else {
                        m3_FreeModule(module);
                    }
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
    }

    /* ---- Route B: anchor. Feed the raw fuzz bytes straight to the parser,
     * keeping the recorded PoC's bytes-to-API mapping so it remains a valid
     * seed and still reaches the original code/element paths. ---- */
    {
        IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result r = m3_ParseModule(env, &module, data, size);
            if (module) {
                r = m3_LoadModule(runtime, module);
                if (r == m3Err_none) {
                    IM3Function f = NULL;
                    m3_FindFunction(&f, runtime, "fib");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
    }

    return 0;
}