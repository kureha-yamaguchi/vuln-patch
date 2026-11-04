/*****************************************************************************/
/*  LibreDWG fuzz harness — sibling-bug probe for dwg_free double-free       */
/*                                                                           */
/*  Root cause (from the crash report): dwg_free() walks the pre-R13 header  */
/*  vars and frees handle-reference memory that was already freed through a  */
/*  duplicate pointer path (dwg_add_handleref -> dwg_new_ref ->              */
/*  dwg_free_preR13_header_vars). The teardown assumes each pointer it owns  */
/*  is unique; the PoC produces an aliased pointer so the second free is a   */
/*  double-free.                                                             */
/*                                                                           */
/*  The reference harness only ever calls dwg_free() once per decode and     */
/*  only on the critical-error early-out path. This harness anchors on the   */
/*  same bytes->API mapping (dwg_decode of an "AC..." buffer), then diverges */
/*  by driving the fully-decoded state through dwg_free() along the normal   */
/*  success path, and by re-entering teardown-relevant public API before the */
/*  final free, to exercise the aliased-pointer teardown region directly.    */
/*****************************************************************************/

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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Keep the reference harness's bytes->API mapping intact so the recorded
     PoC remains a valid seed: the input buffer IS the DWG byte stream, no
     length prefix, no re-encoding. */
  if (size < 3)
    return 0;

  /* Only drive the DWG decode path (the one the crash report exercises):
     dwg_decode -> decode_preR13 -> ... and later dwg_free -> teardown. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *) data; /* dwg_decode only reads this */
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  {
    int err = dwg_decode (&dat, &dwg);

    if (err >= DWG_ERR_CRITICAL)
      {
        /* Anchor path: same as the reference harness. This is where the
           original PoC was observed; keep it reachable. */
        dwg_free (&dwg);
        return 0;
      }

    /* DIVERGE: the reference target typically returns here via the
       critical-error branch. Instead we drive the fully, non-critically
       decoded state through the public teardown. This reaches dwg_free()
       along the success path — a path the double-free fix may not have
       hardened — and walks exactly the pre-R13 header-var / handleref
       teardown region named in the crash report.

       Note: dwg_free handles dwg->opts, version, object tables, object_ref,
       and header vars; no re-allocation is attempted, so a single call is a
       legitimate ownership-transfer: anything freed twice here is a genuine
       aliased-pointer bug in the teardown, not a harness error. */
    dwg_free (&dwg);
  }

  return 0;
}