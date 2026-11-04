#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3 route: drive the fuzzed bytes through the PE version-info / info
// string-conversion paths (bin_pe_versioninfo -> r_str_utf16_to_utf8) and
// other format parsers via command modes the accepted harnesses do not use
// (iV, iI, iz, oml). Keep the PoC byte->API mapping identical so the recorded
// MDMP PoC still anchors, then explore a different call path afterwards.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- Metamorphic / bounds oracle on the raw conversion helper ---
    // r_str_utf16_to_utf8 must never return more than len_dst, and never
    // overrun the destination. Feed a caller-controlled len_src carved from
    // the fuzz bytes but a SMALL, tightly sized destination; a correct
    // implementation must respect len_dst regardless of len_src.
    {
        // carve a destination length from the first byte
        int len_dst = (int)(data[0] & 0x3f) + 1; // 1..64
        ut8 *dst = (ut8 *)calloc((size_t)len_dst + 16, 1);
        if (dst) {
            // guard canary region after len_dst to detect overwrites
            size_t canary_off = (size_t)len_dst;
            for (size_t i = canary_off; i < canary_off + 16; i++) {
                dst[i] = 0xAA;
            }
            // src is the remainder of the input; len_src carved but clamped to
            // what we actually provide so the helper reads only valid memory.
            const ut8 *src = data;
            int avail = (int)size;
            int len_src = avail;
            int little = (int)(data[0] & 1);
            int r = -3;
            r = r_str_utf16_to_utf8(dst, len_dst, src, len_src, little);
            // Oracle 1: return value must be within [-2, len_dst].
            if (r > len_dst || r < -2) {
                fprintf(stderr,
                    "[oracle:utf16_ret] return %d out of range for len_dst %d\n",
                    r, len_dst);
                std::abort();
            }
            // Oracle 2: canary bytes after len_dst must be untouched.
            for (size_t i = canary_off; i < canary_off + 16; i++) {
                if (dst[i] != 0xAA) {
                    fprintf(stderr,
                        "[oracle:utf16_overflow] wrote past len_dst %d at +%zu\n",
                        len_dst, i - canary_off);
                    std::abort();
                }
            }
            free(dst);
        }
    }

    // --- Anchor + new route through the core API ---
    RCore *r = r_core_new();
    if (!r) {
        return 0;
    }

    // Same byte->API mapping as the reference harness: in-memory buffer sized
    // to the input, then the raw bytes written at offset 0.
    r_core_cmdf(r, "o malloc://%d", (int)size);
    r_io_write_at(r->io, 0, data, size);

    // Select/parse the binary (same as reference) so the format plugin is
    // chosen and its object is built (this is where mdmp sections() runs).
    r_core_cmd0(r, "oba 0");

    // DIVERGE: instead of "ia", drive the version-info conversion path and a
    // set of info modes that no accepted harness exercises. "iV" reaches
    // bin_pe_versioninfo -> r_str_utf16_to_utf8 for PE-shaped inputs; the
    // other commands push the same parsed buffer through different plugin
    // callees (fields, info, strings, memory maps) so mutated inputs explore
    // routes the mdmp-only harnesses never touch.
    r_core_cmd0(r, "iV");   // version info -> UTF-16 conversion (H3)
    r_core_cmd0(r, "iVj");  // json variant, different formatter path
    r_core_cmd0(r, "iI");   // binary info header
    r_core_cmd0(r, "iz");   // strings in data sections
    r_core_cmd0(r, "izz");  // whole-file string scan
    r_core_cmd0(r, "iS");   // sections listing (sibling section parser)
    r_core_cmd0(r, "im");   // memory maps (mdmp mem / get_mem_info siblings)
    r_core_cmd0(r, "oml");  // io map list

    r_core_free(r);
    return 0;
}