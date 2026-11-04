/*****************************************************************************/
/*  LibreDWG fuzz harness — H3: obj_string_stream via R2007/R2010 object    */
/*  decode, reached through dwg_read_file (a public entry point no accepted */
/*  harness calls yet).  We drive the fuzzed bytes through the R2007/R2010  */
/*  container path so that obj_string_stream()'s bit_read_B on a separate   */
/*  string stream is exercised on a buffer sized by the decompressor, not   */
/*  by the input file.                                                      */
/*****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>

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

/* Public file entry point from src/dwg.c, declared in dwg.h.
 * Using it instead of dwg_decode exercises the full read_file path
 * (file mmap / read, version sniffing, then decode dispatch), opening a
 * route no accepted harness drives. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16 || size > (4u << 20))
        return 0;

    /* We want to steer the library into the R2007 / R2010+ container
     * branches (decode_R2007 / decode_R2004 -> read_2007/2004_section_header
     * -> dwg_decode_header_variables / object decode -> obj_string_stream).
     * The version magic is the first 6 bytes of a DWG file. The reference
     * target only decodes when chain[0]=='A' && chain[1]=='C', so we splice
     * a version magic selected from the fuzz bytes but keep the rest of the
     * payload as-is so mutation of the PoC still reaches the R13 path too.
     *
     * version magic candidates:
     *   AC1021 = R2007   (separate string stream path, H3)
     *   AC1024 = R2010   (R2004 paged path, decompressor-sized buffers)
     *   AC1027 = R2013
     *   AC1032 = R2018
     * We rotate among these using a carved selector so the fuzzer can
     * explore each dialect, while leaving the original AC1015 reachable. */

    static const char *magics[] = {
        "AC1021", /* R2007  -> obj_string_stream */
        "AC1024", /* R2010  */
        "AC1027", /* R2013  */
        "AC1015", /* R2000  (anchor: original PoC dialect) */
    };
    const unsigned nmagic = (unsigned)(sizeof (magics) / sizeof (magics[0]));

    /* Build a mutable copy of the input so we can splice the magic in. */
    unsigned char *buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Carve the version selector from a byte near the end of the input so
     * that the first 6 bytes (which the fuzzer will also mutate toward a
     * valid magic on its own) are not themselves consumed as the selector.
     * Give libFuzzer the whole range: no clamping to "safe" values. */
    unsigned sel = buf[size - 1] % nmagic;

    /* Only override the magic if the input does not already carry a plausible
     * "AC10"/"AC1" prefix of its own; this keeps the recorded PoC (AC1015...)
     * flowing unchanged into the R13_R2000 anchor while still letting the
     * fuzzer drive the R2007/R2010 variant when it mutates the selector. */
    int force_variant = (buf[0] != 'A' || buf[1] != 'C');
    if (force_variant)
        memcpy (buf, magics[sel], 6);

    /* The reference target requires chain[0..1]=="AC" to decode. Guarantee it. */
    if (buf[0] != 'A' || buf[1] != 'C')
        memcpy (buf, magics[sel], 6);

    /* dwg_read_file wants a filename; use an in-process temp file so we go
     * through the real public entry point (route not exercised by the
     * accepted harnesses).  Keep per-input cost low. */
    char path[64];
    snprintf (path, sizeof (path), "/tmp/llvmfuzz_h3_%d.dwg", (int)getpid ());

    FILE *f = fopen (path, "wb");
    if (!f)
    {
        free (buf);
        return 0;
    }
    fwrite (buf, 1, size, f);
    fclose (f);

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    int err = dwg_read_file (path, &dwg);
    (void)err;

    dwg_free (&dwg);

    unlink (path);
    free (buf);
    return 0;
}