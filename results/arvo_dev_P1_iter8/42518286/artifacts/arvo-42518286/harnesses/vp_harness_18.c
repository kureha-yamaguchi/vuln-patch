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
#ifndef DISABLE_DXF
#  include "out_dxf.h"
#  ifndef DISABLE_JSON
#    include "in_json.h"
#    include "out_json.h"
#  endif
#  include "in_dxf.h"
#endif

/*
 * H8: dwg_add_Document reached from the DXF importer.
 *
 * Root cause: when dwg_add_handleref -> dwg_new_ref fails inside
 * dwg_add_Document it internally calls dwg_free(dwg) and returns NULL.
 * Neither the DXF reader nor the outer caller treats the document as
 * already freed, so the external dwg_free double-frees.
 *
 * Route: build a DXF text container in-harness that starts inside the
 * AC1009 (preR13) dialect and splice the fuzz bytes into the $ACADVER
 * value and the handle/table seed fields, then drive dwg_read_dxf and
 * cleanup via dwg_free. This is a NEW entry point (dwg_read_dxf building
 * the document) distinct from the recorded raw-DWG PoC route, and it is
 * driven before the anchored dwg_free so a fixed build keeps exploring.
 */

/* Emit a DXF scaffold with a 6-byte version slot and a handle seed slot,
   both carved from the fuzz input so libFuzzer owns them fully. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    if (size < 8)
        return 0;

    /* Carve controlling fields directly from the fuzz bytes.
       First 6 bytes -> the $ACADVER string value (AC10xx selects dialect).
       Next 2 bytes -> a 16-bit handle seed used for a table-entry handle. */
    char ver[7];
    memcpy (ver, data, 6);
    ver[6] = '\0';
    /* keep it printable-ish so DXF tokeniser doesn't choke on NULs */
    for (int i = 0; i < 6; i++)
        if (ver[i] == '\n' || ver[i] == '\r' || ver[i] == '\0')
            ver[i] = '0';

    unsigned hseed = (unsigned)data[6] | ((unsigned)data[7] << 8);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Build the DXF text. The leading "  0\nSECTION" makes llvmfuzz-style
       format detection route to dwg_read_dxf; we also directly call
       dwg_read_dxf so the route is deterministic.  We populate HEADER with
       the carved $ACADVER, then a minimal TABLES section whose handles are
       driven by the fuzz bytes so dwg_add_Document / dwg_add_handleref see
       hostile handle values. */

    /* Assemble into a growable buffer. */
    size_t cap = payload_len + 1024;
    char *buf = (char *)malloc (cap + 1);
    if (!buf)
        return 0;

    int n = snprintf (
        buf, cap,
        "  0\nSECTION\n"
        "  2\nHEADER\n"
        "  9\n$ACADVER\n  1\n%s\n"
        "  9\n$HANDSEED\n  5\n%X\n"
        "  0\nENDSEC\n"
        "  0\nSECTION\n"
        "  2\nTABLES\n"
        "  0\nTABLE\n  2\nLAYER\n  5\n%X\n  70\n  1\n"
        "  0\nLAYER\n  2\n0\n  5\n%X\n  70\n  0\n  62\n  7\n  6\nCONTINUOUS\n"
        "  0\nENDTAB\n"
        "  0\nTABLE\n  2\nLTYPE\n  5\n%X\n  70\n  1\n"
        "  0\nLTYPE\n  2\nCONTINUOUS\n  5\n%X\n  70\n  0\n  3\nSolid\n  72\n 65\n  73\n  0\n  40\n0.0\n"
        "  0\nENDTAB\n"
        "  0\nENDSEC\n",
        ver,
        hseed,
        (unsigned)(hseed + 1),
        (unsigned)(hseed + 2),
        (unsigned)(hseed + 3),
        (unsigned)(hseed + 4));

    if (n < 0) {
        free (buf);
        return 0;
    }
    size_t used = (size_t)n;
    if (used > cap) used = cap;

    /* Splice the remaining fuzz bytes verbatim as an OBJECTS/ENTITIES
       blob so mutations drive extra parse paths, then close the file. */
    if (payload_len) {
        size_t avail = cap - used;
        size_t take = payload_len < avail ? payload_len : avail;
        memcpy (buf + used, payload, take);
        used += take;
    }

    const char *tail = "\n  0\nEOF\n";
    size_t tlen = strlen (tail);
    if (used + tlen <= cap) {
        memcpy (buf + used, tail, tlen);
        used += tlen;
    }
    buf[used] = '\0';

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)buf;
    dat.size = used + 1;   /* include the NUL so the DXF reader sees termination */
    dat.byte = 0;
    dat.bit = 0;

    /* Drive the real DXF importer: this is the dwg_add_Document /
       dwg_add_handleref -> dwg_new_ref route (H8). */
    int err = dwg_read_dxf (&dat, &dwg);

    /* Match the reference harness cleanup: unconditionally free the
       document. On the vulnerable build, if the importer already freed
       it via the internal error path, this second free double-frees. */
    (void)err;
    dwg_free (&dwg);

    free (buf);
    return 0;
}