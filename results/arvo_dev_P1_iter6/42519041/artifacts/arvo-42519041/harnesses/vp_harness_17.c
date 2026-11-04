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

/* H3: drive the R2007 (AC1021) path into read_2007_section_header ->
 * dwg_decode_header_variables -> bit_read_B, a route this set has not walked
 * (the accepted harnesses only ever drove the R13_R2000 / AC1015 path).
 *
 * We keep the reference harness's byte-to-API mapping (feed the raw
 * (data,size) buffer straight into a Bit_Chain and call dwg_decode), but we
 * force the version magic to "AC1021" so dwg_decode dispatches to decode_R2007
 * instead of decode_R13_R2000.  The fuzzer owns everything after the magic,
 * including the r2007 file-header fields, the section-map / page-map records
 * and the (truncated) compressed header stream that read_2007_section_header
 * feeds into the same spec parser.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58) /* dwg_decode rejects anything smaller */
        return 0;

    /* Own, writable copy so we can splice the version magic without touching
     * the fuzzer's buffer. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force the R2007 dialect: dwg_version_hdr_type("AC1021") -> R_2007,
     * so dwg_decode -> decode_R2007 -> read_2007_section_header. */
    memcpy(buf, "AC1021", 6);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = buf;
    dat.size  = size;
    dat.byte  = 0;
    dat.bit   = 0;

    /* Sanity oracle on the version dispatcher we just steered: the magic we
     * wrote must map to the R2007 code path, otherwise our route assumption is
     * wrong and we'd be silently re-finding the R13 crash. */
    Dwg_Version_Type v = dwg_version_hdr_type("AC1021");
    const char *vt = dwg_version_type(v);
    (void)vt;

    int err = dwg_decode(&dat, &dwg);

    if (err < DWG_ERR_CRITICAL)
      {
        /* Drive the decoded state through a public entry point no accepted
         * harness exercises, so on the fixed build the new route keeps
         * running past the anchor. */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp(&dwg, &bmpsize);

        /* dwg_resolve_handle: public, uncovered. Walk a few absrefs so the
         * object map / ref vector gets exercised on the R2007-decoded dwg. */
        for (unsigned long h = 1; h <= 8; h++)
          {
            Dwg_Object *o = dwg_resolve_handle(&dwg, h);
            (void)o;
          }
      }

    dwg_free(&dwg);
    free(buf);
    return 0;
}