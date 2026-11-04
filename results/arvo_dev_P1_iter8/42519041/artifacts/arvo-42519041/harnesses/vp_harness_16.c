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

/* R2007 magic -> dwg_decode dispatches to decode_R2007, the DIFFERENT entry
   branch that reaches dwg_decode_header_variables / obj_string_stream ->
   bit_read_B via the R2007 section/object string stream, a path the
   R13-R2000 fix did not harden. */
static const char R2007_MAGIC[6] = { 'A','C','1','0','2','1' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails if size < 58; need enough to reach object decode. */
    if (size < 128)
        return 0;

    /* Build an R2007-dialect container in the harness: fixed magic up front,
       fuzzer owns everything after (version date bytes, section locator,
       object bitsize/size fields that position str->byte at the boundary). */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, total);
    /* Splice the R2007 magic so decode_R2007 branch is taken from the start. */
    memcpy(buf, R2007_MAGIC, sizeof(R2007_MAGIC));
    buf[total] = '\0';

    /* --- Metamorphic / oracle check on version detection ---
       dwg_version_hdr_type must, for any correct implementation, map the exact
       6-byte magic we just wrote to the R2007 version and agree with what
       dwg_decode records in dwg.header.from_version. If decode records a
       DIFFERENT from_version for the same unmodified magic, the version
       dispatch is inconsistent. */
    char magic[8];
    memcpy(magic, buf, 6);
    magic[6] = '\0';
    magic[7] = '\0';
    Dwg_Version_Type hdr_ver = dwg_version_hdr_type(magic);

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);

    if (err < DWG_ERR_CRITICAL)
      {
        /* Oracle: from_version reported by decode must match the standalone
           header-type classifier for the identical magic bytes. Any correct
           implementation keeps these in sync. */
        if (dwg.header.from_version != hdr_ver)
          {
            fprintf(stderr,
                    "[oracle:r2007-version-mismatch] decode from_version=%d "
                    "hdr_type=%d for magic AC1021\n",
                    (int)dwg.header.from_version, (int)hdr_ver);
            abort();
          }

        /* Open a second real route no accepted harness uses: pull the embedded
           thumbnail/preview out via dwg_bmp. On R2007 this walks the decoded
           thumbnail chain which the R2007 section decode populated. */
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp(&dwg, &bmpsize);
        (void)bmp; /* owned by dwg; do not free */
        (void)bmpsize;
      }

    dwg_free(&dwg);
    free(buf);
    return 0;
}