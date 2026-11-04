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

/* H6: dwg_decode version-dispatch harness.
 *
 * Root cause: dwg_decode blindly branches into decode_preR13 for any
 * PRE(R_13b1) magic and only enforces dat->size>=58, trusting downstream
 * pre-R13 header length checks. The version-selection (6-byte magic) controls
 * which unvalidated-size entities path is entered.
 *
 * This harness owns the 6-byte magic field: it splices the fuzzer bytes into
 * the magic at offset 0 so libFuzzer can select different pre-R13 dialects
 * (AC1006/AC1009/AC1.40/...) each reaching a different size-trusting path.
 *
 * It first exercises a NEW route into the region: dwg_version_hdr_type /
 * dwg_version_struct / dwg_version_type on the carved magic (classifying the
 * dialect before decode), then drives the full buffer through dwg_decode.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  char magic[8];

  if (size < 58)
    return 0;

  /* Make our own copy so we can own the magic field while leaving the rest
     of the fuzzed payload intact (the PoC seed remains a valid input). */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* The reference harness only decodes when chain[0]=='A' && chain[1]=='C'.
     Force the dialect selector to land in the pre-R13 ("AC...") space so the
     fuzzer starts inside the right branch instead of discovering it. We keep
     fuzz-controlled bytes in positions 2..5 of the magic so the fuzzer can
     wander across AC1006/AC1009/AC1.40 and sibling pre-R13 dialects. */
  buf[0] = 'A';
  buf[1] = 'C';
  /* bytes 2..5 stay whatever the fuzzer produced (carved region) */

  /* Build the NUL-terminated 6-byte magic exactly like dwg_decode does. */
  memcpy (magic, buf, 6);
  magic[6] = '\0';
  magic[7] = '\0';

  /* NEW ROUTE: classify the dialect via the public version helpers before
     decoding. These are region functions no accepted harness drives through
     a fuzzed magic. They are also a cheap oracle target below. */
  {
    Dwg_Version_Type ver = dwg_version_hdr_type (magic);
    const struct dwg_versions *vs = dwg_version_struct (ver);
    const char *vt = dwg_version_type (ver);

    /* Oracle: dwg_version_struct and a non-empty dwg_version_type must agree
       about whether the version is known. If dwg_version_type reports a real
       named version (non-empty string) for a version code, then
       dwg_version_struct must also be able to describe it; a disagreement
       means the version tables are inconsistent — true of no correct
       implementation. Guard against the explicit "invalid" classification
       (ver == 0 is the "unknown/invalid" sentinel dwg_decode checks for). */
    if (ver != (Dwg_Version_Type)0 && vt && vt[0] != '\0' && vs == NULL)
      {
        fprintf (stderr,
                 "[oracle:version-table] named version %s has no "
                 "dwg_version_struct entry\n",
                 vt);
        abort ();
      }
  }

  /* ANCHOR: drive the full (owned-magic) buffer through dwg_decode, the public
     version-dispatch entry that selects decode_preR13 for pre-R13 magics. */
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;
  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
    {
      /* Only touch results when decode did not fail critically. */
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}