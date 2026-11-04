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

/* H5: dwg_new_ref — grow object_ref[] past initial capacity on a pre-R13
 * file, then exercise encode (new route) and finally dwg_free (anchor).
 *
 * The PoC is an 'AC1010' pre-R13 DWG whose header section offsets/counts
 * (the 0xffffffff fields) drive decode_preR13 into dwg_add_Document, which
 * installs header-var handlerefs through dwg_add_handleref/dwg_new_ref and
 * registers each in dwg->object_ref[]. We keep that bytes->dwg_decode
 * mapping, but splice the controlling table/entity-count fields from the
 * fuzz bytes so large counts force object_ref[] to realloc-grow.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Need at least enough to form a pre-R13 container. */
  if (size < 8)
    return 0;

  /* Build the variant container in the harness: fixed 'AC1010' magic so the
   * library takes the pre-R13 branch (header.version < R_13 =>
   * dwg_free_preR13_header_vars and decode_preR13), then splice the fuzz
   * bytes into the fields that matter (the pre-R13 header section offsets
   * and table/entity counts live right after the 6-byte magic in this
   * dialect). Give libFuzzer the whole range of those fields. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Force the leading magic to a pre-R13 version string so the 'AC' branch
   * of dwg_decode selects decode_preR13 regardless of what the fuzzer put
   * in the first bytes. Everything after byte 6 (the section offsets and
   * table/entity counts the root-cause statement names as controlling) is
   * left entirely under fuzzer control. */
  const char magic[6] = { 'A', 'C', '1', '0', '1', '0' };
  memcpy (buf, magic, 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Harness still frees the partially built dwg, like the reference. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* --- NEW ROUTE: drive the decoded, ref-grown dwg through dwg_encode
   * before the anchored free. The encoder re-walks object_ref[] and the
   * header-var handlerefs that dwg_add_Document aliased, so if the grow
   * logic left stale / aliased entries the encode path hits them along a
   * route the accepted set never drives for a pre-R13 grown-refs input. */
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
  bit_chain_set_version (&out_dat, &dat);
  /* Try to round-trip to a few versions so object_ref aliases are walked
   * through different encode branches. Keep version fields sane; the
   * encoder owns its own output allocation. */
  out_dat.version = dwg.header.version;
  out_dat.from_version = dwg.header.from_version;

  /* Oracle: object_ref[] invariant. If num_object_refs is non-zero the
   * array pointer must be non-NULL, and vice versa for the counted entries
   * dwg_free's final loop iterates. A grow that left the count ahead of a
   * failed realloc would have the loop read freed/stale slots — detect the
   * structural inconsistency any correct implementation never has. */
  if (dwg.num_object_refs && !dwg.object_ref)
    {
      fprintf (stderr,
               "[oracle:objref-count-null] num_object_refs=%u but object_ref=NULL\n",
               (unsigned)dwg.num_object_refs);
      abort ();
    }

  (void)dwg_encode (&dwg, &out_dat);
  if (out_dat.chain)
    bit_chain_free (&out_dat);

  /* --- ANCHOR: the known crash site. On the vulnerable build this
   * double-frees the header-var refs aliased in object_ref[]; on the fixed
   * build it returns cleanly and the fuzzer keeps exploring the encode
   * route above with mutated counts. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}