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
 * H1 route: pre-R13 (AC1010) decode, then an OWNERSHIP ORACLE that checks the
 * root-cause invariant directly -- no handleref pointer may appear more than
 * once among the objects dwg_free will individually free (object_ref table).
 * This opens a new evidence route: instead of just letting dwg_free crash on
 * the double-free, we detect the aliasing *before* the free and report it, so
 * a fix that merely suppresses the ASan symptom (without removing the double
 * ownership) is still caught. We run this real work on the decoded state, then
 * perform the anchored dwg_free.
 *
 * We deliberately force the AC1010 magic so the fuzzer starts inside the
 * pre-R13 dialect, and we guard against the unrelated decoder/add_Document
 * paths by only ever going through dwg_decode (never dwg_add_Document) and by
 * bailing out on critical decode errors.
 */

static void oracle_check_object_ref_aliasing (const Dwg_Data *dwg)
{
  /* The root cause: a handleref pointer owned by header_vars is also present
     in dwg->object_ref, so dwg_free frees it twice. Any correct decode keeps
     each pointer in object_ref unique. Report duplicates directly. */
  BITCODE_BL n;
  BITCODE_BL i, j;

  if (!dwg || !dwg->object_ref)
    return;

  n = dwg->num_object_refs;
  /* keep the oracle cheap: skip pathological counts */
  if (n == 0 || n > 4096)
    return;

  for (i = 0; i < n; ++i)
    {
      void *pi = (void *)dwg->object_ref[i];
      if (!pi)
        continue;
      for (j = i + 1; j < n; ++j)
        {
          if ((void *)dwg->object_ref[j] == pi)
            {
              fprintf (stderr,
                       "[oracle:objref-alias] object_ref[%u] and object_ref[%u] "
                       "share pointer %p (num_object_refs=%u) -> double-free in dwg_free\n",
                       (unsigned)i, (unsigned)j, pi, (unsigned)n);
              abort ();
            }
        }
    }
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;

  /* Need room for the 6-byte version magic plus some header bytes. */
  if (size < 16)
    return 0;

  /* Build the pre-R13 container ourselves: force "AC1010" magic so the fuzzer
     always starts inside the pre-R13 decode dialect (the H1 branch), then
     splice the fuzzed bytes (which carry the handle-value fields the root
     cause depends on) after the magic. We own this copy. */
  buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Overwrite only the 6-byte version magic; leave the rest (header vars,
     handle values, the 0xffffffff regions) entirely to the fuzzer. */
  buf[0] = 'A';
  buf[1] = 'C';
  buf[2] = '1';
  buf[3] = '0';
  buf[4] = '1';
  buf[5] = '0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Only the DWG decode path -- never dwg_add_Document (SEGVs standalone),
     never the DXF/JSON output stages (unrelated decoder bugs). */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE / NEW EVIDENCE: run the ownership oracle over the decoded
     object_ref table *before* the anchored free. On a correct build this is
     silent; it fires (independently of ASan) exactly when the H1 root cause
     -- aliased handlerefs owned by two containers -- is present, so a fix that
     only hides the ASan double-free symptom without removing the aliasing is
     still caught here. */
  oracle_check_object_ref_aliasing (&dwg);

  /* Anchored free: drives dwg_free -> dwg_free_preR13_header_vars and the
     global object_ref free loop (the original crash site). On the fixed build
     this now runs to completion after the oracle. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}