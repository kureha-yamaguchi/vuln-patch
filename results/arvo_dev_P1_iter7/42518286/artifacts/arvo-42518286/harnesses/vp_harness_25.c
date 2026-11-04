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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the 6-byte version magic to pick pre-R13 decode. */
    if (size < 6)
        return 0;

    /* Only exercise DWG decode path (the reference harness gate: 'A','C'). */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Build the container in-harness: force the AC1010 (pre-R13) dialect so
       the fuzzer starts inside the right branch, then splice fuzz bytes into
       the handle-value region the header variables are parsed from. */
    unsigned char *buf = (unsigned char *)malloc (size);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    /* Pin the version magic to AC1010 so decode_preR13 is taken regardless
       of how the fuzzer mutated bytes 0..5; leave the rest (handle fields,
       the 0xffffffff regions) fully under the fuzzer's control. */
    memcpy (buf, "AC1010", 6);

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: drive the decoded (pre-R13) state through the thumbnail/BMP
       extraction public API before freeing. This is the entry whose only
       other dwg_free caller (bmp_free_dwg) lives in the same region; exercising
       the BMP extraction on a pre-R13 Dwg_Data walks the thumbnail chain and
       object tables that alias the same handleref allocations. */
    BITCODE_RL bmpsize = 0;
    unsigned char *bmp = (unsigned char *)dwg_bmp (&dwg, &bmpsize);
    (void)bmp; /* owned by dwg->thumbnail / internal; do not free. */

    /* Oracle: object_ref table must be internally consistent. If a producer
       (dwg_new_ref / dwg_add_handleref) registered a ref, num_object_refs must
       reflect it; a non-NULL table with a zero count (or vice versa) signals
       the ownership bookkeeping that the aliasing double-free stems from. */
    if (dwg.object_ref != NULL && dwg.num_object_refs == 0)
      {
        fprintf (stderr,
                 "[oracle:objref_count] object_ref table present but "
                 "num_object_refs==0 (ownership bookkeeping inconsistent)\n");
        abort ();
      }
    if (dwg.object_ref == NULL && dwg.num_object_refs != 0)
      {
        fprintf (stderr,
                 "[oracle:objref_table] num_object_refs=%u but object_ref "
                 "table is NULL\n", (unsigned)dwg.num_object_refs);
        abort ();
      }

    /* Anchored free: same site the PoC drives, but reached after the BMP
       extraction route above. On the fixed build this whole path runs and the
       fuzzer explores onward from the thumbnail/object-table state. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}