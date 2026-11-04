/* OSS-Fuzz variant-analysis harness for libredwg.
 * Assigned sibling hypothesis H2: dwg_free_header_vars (R13+ header-var free path).
 *
 * Root cause under test: pre-R13 and R13+ header variable handles are stored as
 * handleref pointers that may alias entries in dwg->object_ref; dwg_free frees a
 * handleref once in dwg_free_{preR13_,}header_vars and again in the object_ref
 * loop. H1/PoC exercises the preR13 branch; here we force the R13+ branch
 * (version magic 'AC101x'..'AC103x') so dwg_free takes dwg_free_header_vars and
 * we test whether the same alias-with-object_ref double-free pattern survives
 * post-R13.
 *
 * Anchor: keep the reference harness's bytes->API mapping (pass data/size to
 * dwg_decode via a Bit_Chain that aliases the buffer, DWG branch 'AC').
 * Diverge: (1) splice a fixed R13+ version magic into the first 6 bytes so the
 * decoder/free take the else-branch; (2) after decode, drive the parsed state
 * through an uncovered route (dwg_write_file / re-encode) and an oracle that
 * checks the header-var handleref / object_ref aliasing invariant before the
 * anchored dwg_free runs.
 */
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

/* R13+ version magics, one per low nibble selector carved from the fuzz input. */
static const char *const r13plus_magic[] = {
  "AC1012", /* R_13   */
  "AC1014", /* R_14   */
  "AC1015", /* R_2000 */
  "AC1018", /* R_2004 */
  "AC1021", /* R_2007 */
  "AC1024", /* R_2010 */
  "AC1027", /* R_2013 */
  "AC1032", /* R_2018 */
};

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t i;

  /* Need room for the 6-byte version tag plus a little payload. */
  if (size < 8)
    return 0;

  /* Carve the version selector from a fuzz byte, but splice a FIXED R13+ magic
     so the library enters the dwg_free_header_vars branch rather than preR13.
     The fuzzer still owns everything after byte 6 (the header section table and
     the handle/offset fields that populate header_vars and object_ref). */
  buf = (unsigned char *)malloc (size);
  if (!buf)
    return 0;
  memcpy (buf, data, size);

  {
    unsigned sel = data[0] % (sizeof (r13plus_magic) / sizeof (r13plus_magic[0]));
    memcpy (buf, r13plus_magic[sel], 6);
  }
  /* byte 6 kept as a separator-ish field; leave remainder to the fuzzer */

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  memset (&dwg, 0, sizeof (dwg));

  /* Anchored decode: same construction as the reference harness (DWG branch). */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* Confirm we actually landed on the R13+ side; if the magic decoded to a
     preR13 version anyway, that's the H1 route — skip to avoid re-finding it. */
  if (dwg.header.version < R_13)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* ----- Oracle: header-var / object_ref aliasing invariant -----
     The crash's root cause is a handleref pointer owned by two containers.
     dwg_free frees every non-NULL dwg->object_ref[i] once. If two distinct
     slots hold the SAME non-NULL pointer, dwg_free WILL double-free it
     regardless of which branch (preR13 or header_vars) ran first. Detect this
     duplicate-ownership condition explicitly, before dwg_free is called, so a
     fix that merely papered over the reported symptom at one site still trips
     here. O(n^2) but bounded for small fuzz inputs. */
  if (dwg.object_ref && dwg.num_object_refs > 1
      && dwg.num_object_refs < 4096)
    {
      BITCODE_BL n = dwg.num_object_refs;
      BITCODE_BL a, b;
      for (a = 0; a < n; ++a)
        {
          void *pa = (void *)dwg.object_ref[a];
          if (!pa)
            continue;
          for (b = a + 1; b < n; ++b)
            {
              if ((void *)dwg.object_ref[b] == pa)
                {
                  fprintf (stderr,
                           "[oracle:object_ref_alias] object_ref[%u] and "
                           "object_ref[%u] share pointer %p "
                           "(version %d) -> dwg_free will double-free\n",
                           (unsigned)a, (unsigned)b, pa,
                           (int)dwg.header.version);
                  abort ();
                }
            }
        }
    }

  /* ----- New route: re-encode the decoded R13+ document -----
     This drives the same parsed header_vars/object_ref state through the
     encoder (a path no accepted harness exercises for this region) before the
     anchored free. On the fixed build, where the double-free is gone, this lets
     the fuzzer explore encode of R13+ docs built from mutated headers. */
  {
    Bit_Chain out = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version (&out, &dat);
    out.version = dwg.header.version;
    out.from_version = dwg.header.from_version;
    (void)dwg_encode (&dwg, &out);
    if (out.chain)
      bit_chain_free (&out);
  }

  /* Anchored free: takes the dwg_free_header_vars (R13+) branch per H2. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}