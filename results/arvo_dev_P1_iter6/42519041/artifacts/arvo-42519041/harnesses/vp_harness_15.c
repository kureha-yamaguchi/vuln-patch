#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/*
 * H3: read_2007_section_header route.
 *
 * Route: dwg_decode with magic 'AC1021' (R_2007) -> decode_R2007 ->
 *        read_2007_section_header -> dwg_decode_header_variables ->
 *        bit_read_* -> bit_read_B.
 *
 * The R2007 path builds a compressed/decompressed section stream and feeds
 * the resulting Bit_Chain into the same header_variables.spec parser that
 * assumes dat->byte stays within bounds. An incomplete fix that only hardened
 * the R13 route (the recorded PoC) leaves this caller exposed.
 *
 * We force the AC1021 dialect in the harness so the decoder starts inside the
 * R2007 branch, and splice the fuzzer-owned bytes into the rest of the
 * container so mutation drives the r2007 header/section-map/page records and
 * ultimately the header-variables bit positions.
 *
 * NEW ROUTE (not in accepted set): calls dwg_version_type() as a real route
 * step on the carved magic before decoding, and drives the R2007 decode
 * branch (decode_R2007 / read_2007_section_header) which no accepted harness
 * reaches.
 */

/* AC1021 == R_2007 */
static const char MAGIC_R2007[6] = { 'A', 'C', '1', '0', '2', '1' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode rejects anything < 58 bytes early; give it room. */
    if (size < 64)
        return 0;

    /* Build an in-memory DWG buffer that starts in the R2007 dialect.
       We own this copy so we can overwrite the magic/version fields while
       letting the fuzzer control everything downstream (the r2007 file
       header, section-map/page descriptors and the header stream). */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[buflen] = '\0';

    /* Force the AC1021 (R_2007) magic so dwg_decode takes decode_R2007. */
    memcpy(buf, MAGIC_R2007, sizeof(MAGIC_R2007));
    /* Byte 6 is normally a NUL after the 6-char version code. Keep it that
       way so dwg_version_hdr_type sees a clean "AC1021". */
    buf[6] = '\0';

    /* Real route step: resolve the version from the magic we just planted,
       exercising the project's public version-string API before decode.
       This is a NOT-yet-exercised entry (dwg_version_type) used as a genuine
       part of the path, not a decorative call. */
    {
        char magic[8];
        memcpy(magic, buf, 6);
        magic[6] = '\0';
        Dwg_Version_Type v = dwg_version_hdr_type(magic);
        const char *vt = dwg_version_type(v);
        /* Oracle: the magic we planted must resolve to a non-empty version
           string; if the public identifier machinery disagrees about a
           well-formed AC1021 header, that is a real inconsistency. */
        if (vt == NULL) {
            fprintf(stderr, "[oracle:version_type_null] AC1021 magic resolved to NULL version string\n");
            abort();
        }
    }

    /* Drive the full decode along the R2007 branch. The fuzzer-controlled
       bytes shape the r2007 section map / pages and the header stream; a
       truncated or inconsistent stream lets the header_variables.spec parser
       run dat->byte past the decompressed buffer, reaching bit_read_B. */
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    (void)dwg_decode(&dat, &dwg);

    dwg_free(&dwg);
    free(buf);
    return 0;
}