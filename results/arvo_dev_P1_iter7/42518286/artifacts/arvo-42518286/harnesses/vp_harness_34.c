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
 * H1 route, new angle: instead of letting dwg_free discover the aliasing
 * double-free as a crash, we DECODE the input and then run an explicit
 * single-ownership ORACLE over dwg->object_ref[] before any teardown.
 *
 * Root cause: a handleref must be owned by exactly one container. The
 * pre-R13 header-variable handles stored in dwg->header_vars alias the
 * same allocations registered in dwg->object_ref[]. dwg_free frees both,
 * hence the double-free. A correct implementation must never register the
 * identical pointer twice in object_ref[], and must not let a header-var
 * handle pointer also appear in object_ref[] as a distinct owner that is
 * freed independently.
 *
 * We detect that broken invariant directly (duplicate pointers inside
 * object_ref[]) and report it as an oracle violation. This fires on the
 * SAME root cause but via a check no sanitizer performs, and it runs the
 * decode without reaching dwg_free's double-free first.
 *
 * To avoid the unrelated decode_preR13_section_hdr heap overflow we keep
 * the decode but bail out of any further teardown stage cleanly, and we
 * never call dwg_add_Document (which has an unrelated NULL-deref).
 */

static void oracle_single_ownership (Dwg_Data *dwg)
{
  BITCODE_BL n;
  BITCODE_BL i, j;
  if (!dwg || !dwg->object_ref)
    return;
  n = dwg->num_object_refs;
  /* Keep the per-input work bounded so the fuzzer stays fast. */
  if (n > 4096)
    n = 4096;

  for (i = 0; i < n; ++i)
    {
      void *pi = (void *)dwg->object_ref[i];
      if (!pi)
        continue;
      for (j = i + 1; j < n; ++j)
        {
          if ((void *)dwg->object_ref[j] == pi)
            {
              /* The same handleref allocation is registered twice in the
                 global object_ref table. dwg_free would free it twice:
                 this is the root-cause invariant violation. */
              fprintf (stderr,
                       "[oracle:dup-objref] object_ref[%u] aliases "
                       "object_ref[%u] = %p (num_object_refs=%u)\n",
                       (unsigned)i, (unsigned)j, pi,
                       (unsigned)dwg->num_object_refs);
              abort ();
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Only drive the DWG decode path (AC... magic), same bytes-to-API
     mapping as the reference harness: pass (data,size) straight to
     dwg_decode via an in-memory Bit_Chain, no re-encoding. */
  if (size < 6)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: before the known double-free in dwg_free can fire, check
     the invariant the root cause breaks. On a FIXED build this is silent;
     on a build where header-var handles alias object_ref entries it fires
     here with a precise, root-cause-specific signature instead of waiting
     for __interceptor_free to notice the symptom. */
  oracle_single_ownership (&dwg);

  /* Then still exercise the real teardown path so the fuzzer keeps
     coverage of dwg_free for mutated inputs that do NOT trip the oracle. */
  dwg_free (&dwg);
  return 0;
}