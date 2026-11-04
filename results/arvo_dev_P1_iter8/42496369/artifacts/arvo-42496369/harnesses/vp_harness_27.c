#include <stdint.h>
#include <stddef.h>
#include "wasm3.h"

#include <stdlib.h>
#include <string.h>

/*
 * H2: ParseSection_Type
 *
 * Root cause under test: ReadLEB_u32 / ReadLebUnsigned trust the section's
 * (bytes, end) span and advance *io_bytes with only `ptr < i_end` as a guard.
 * ParseSection_Type reads numTypes, then per-type form/numArgs/numRets/arg
 * bytes with ReadLEB_* over the section span. A Type section whose declared
 * counts are large relative to the actual bytes drives those readers to the
 * span edge repeatedly -- the same unvalidated-span assumption as the PoC,
 * reached through a different section parser.
 *
 * Route: m3_ParseModule only. We deliberately do NOT call m3_LoadModule or
 * m3_FindFunction here, so we never enter InitDataSegments/EvaluateExpression
 * (the unrelated op_Const64 path). The anchor keeps the reference harness's
 * exact byte->API mapping: raw (data,size) handed to m3_ParseModule, so the
 * recorded PoC remains a valid seed. Then we build a synthetic Type-section
 * container around the fuzz bytes and parse that as the new route.
 */

static void parse_once (IM3Environment env, const uint8_t *buf, size_t len)
{
    if (!env) return;
    IM3Module module = NULL;
    M3Result r = m3_ParseModule (env, &module, buf, len);
    /* On success, m3_ParseModule retains ownership of the data pointer we
     * passed in; it is tied to the module. We never load it. Free the module
     * (which releases the parse state) only on success; on failure the module
     * is not produced. */
    if (r == m3Err_none && module) {
        m3_FreeModule (module);
    }
    (void) r;
}

/* Emit an unsigned LEB128 value into out (max 5 bytes for u32). */
static size_t emit_uleb (uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > 256*1024) {
        return 0;
    }

    IM3Environment env = m3_NewEnvironment ();
    if (!env) return 0;

    /* ---- ANCHOR: reference harness byte->API mapping, parse only. ----
     * The recorded PoC crashes in the compile/InitElements path, which is
     * only reached via LoadModule/FindFunction. We keep the identical
     * m3_ParseModule(data,size) call so the PoC bytes still exercise the
     * section parsers (including ParseSection_Type) exactly as upstream,
     * but stop before the stages that host the unrelated op_Const64 bug. */
    parse_once (env, data, size);

    /* ---- NEW ROUTE: synthetic Type-section container. ----
     * Build magic+version, then a Type section (id 0x01) whose size and
     * numTypes/form/numArgs/numRets fields are carved from the fuzz bytes,
     * so ParseSection_Type runs ReadLEB_u32/ReadLEB_i7 over a span the
     * fuzzer can truncate or over-declare. */
    {
        uint8_t hdr[16];
        size_t hn = 0;
        hdr[hn++] = 0x00; hdr[hn++] = 0x61; hdr[hn++] = 0x73; hdr[hn++] = 0x6d; /* \0asm */
        hdr[hn++] = 0x01; hdr[hn++] = 0x00; hdr[hn++] = 0x00; hdr[hn++] = 0x00; /* version 1 */

        /* The rest of (data,size) is the raw payload of the Type section.
         * We prefix it with: section id (0x01) + section size (LEB) so the
         * parser dispatches it to ParseSection_Type and hands it a span of
         * exactly `size` bytes. The payload's own first LEB is numTypes,
         * fully fuzzer-controlled (unclamped). */
        size_t payload_len = size;

        uint8_t sizeleb[5];
        size_t sln = emit_uleb (sizeleb, (uint32_t) payload_len);

        size_t total = hn + 1 /*section id*/ + sln + payload_len;
        uint8_t *mod = (uint8_t *) malloc (total);
        if (mod) {
            size_t off = 0;
            memcpy (mod + off, hdr, hn); off += hn;
            mod[off++] = 0x01; /* Type section id */
            memcpy (mod + off, sizeleb, sln); off += sln;
            memcpy (mod + off, data, payload_len); off += payload_len;

            parse_once (env, mod, total);
            free (mod);
        }
    }

    /* ---- NEW ROUTE 2: mismatched declared section size.
     * Same Type section but with a declared size LARGER than the bytes we
     * actually provide, so ParseSection_Type's span end is pushed beyond the
     * real buffer -- directly exercising the "mis-set i_end lets the LEB read
     * walk off" variant of the root-cause assumption. */
    {
        uint8_t hdr[16];
        size_t hn = 0;
        hdr[hn++] = 0x00; hdr[hn++] = 0x61; hdr[hn++] = 0x73; hdr[hn++] = 0x6d;
        hdr[hn++] = 0x01; hdr[hn++] = 0x00; hdr[hn++] = 0x00; hdr[hn++] = 0x00;

        /* Use a slice of the fuzz bytes as a short payload, but declare a
         * larger size. Pull the inflation amount from the first fuzz byte. */
        size_t have = size;
        uint32_t inflate = (uint32_t) data[0] + 1u; /* 1..256 extra declared */
        uint8_t sizeleb[5];
        size_t sln = emit_uleb (sizeleb, (uint32_t) (have + inflate));

        size_t total = hn + 1 + sln + have;
        uint8_t *mod = (uint8_t *) malloc (total);
        if (mod) {
            size_t off = 0;
            memcpy (mod + off, hdr, hn); off += hn;
            mod[off++] = 0x01;
            memcpy (mod + off, sizeleb, sln); off += sln;
            memcpy (mod + off, data, have); off += have;

            parse_once (env, mod, total);
            free (mod);
        }
    }

    m3_FreeEnvironment (env);
    return 0;
}