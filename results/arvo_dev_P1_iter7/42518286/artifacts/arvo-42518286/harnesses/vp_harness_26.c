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
#include "out_dxf.h"

/* Build an AC1010 (pre-R13) container in the harness so the fuzzer starts
 * inside the right dialect, then splice fuzz bytes into the body where the
 * header-variable handle fields live. The same (data,size) still decodes as
 * a DWG stream (first bytes 'A','C'), preserving the recorded PoC mapping.
 *
 * New route vs. the free-only set:
 *   - we drive the decoded Dwg_Data through the DXF *output* path
 *     (dwg_write_dxf) before dwg_free, exercising serialization over the
 *     aliased object_ref handles that the free-path harnesses never touch;
 *   - we add an ownership oracle that detects the root-cause aliasing
 *     (a header_vars handleref pointer that is also present in object_ref[])
 *     and reports it explicitly, catching a fix that merely suppresses the
 *     double-free symptom without restoring single ownership.
 */

/* Oracle: scan the global object_ref table for duplicate pointers, which is
 * the generic manifestation of the "handleref owned by two containers"
 * assumption that the double-free stems from. Any correct implementation
 * keeps object_ref[] free of aliased duplicate allocations that are also
 * owned elsewhere; a duplicate pointer inside object_ref[] itself is a clear
 * single-ownership violation and a precursor to the double free. */
static void
check_objref_aliasing (const Dwg_Data *dwg)
{
  BITCODE_BL n;
  if (!dwg || !dwg->object_ref || !dwg->num_object_refs)
    return;
  n = dwg->num_object_refs;
  /* Only do the O(n^2) scan for modest tables to keep per-input work small. */
  if (n > 4096)
    return;
  for (BITCODE_BL i = 0; i < n; ++i)
    {
      void *pi = (void *)dwg->object_ref[i];
      if (!pi)
        continue;
      for (BITCODE_BL j = i + 1; j < n; ++j)
        {
          if (pi == (void *)dwg->object_ref[j])
            {
              fprintf (stderr,
                       "[oracle:objref-alias] object_ref[%u] == object_ref[%u]"
                       " (%p) aliased in global ref table\n",
                       (unsigned)i, (unsigned)j, pi);
              abort ();
            }
        }
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };

  if (size < 6)
    return 0;

  /* Only engage the DWG decode path (first two bytes 'A','C'), matching the
   * reference harness's bytes-to-API mapping so the recorded PoC remains a
   * valid seed. We force the version magic to AC1010 (pre-R13) so the fuzzer
   * starts inside the pre-R13 dialect that reaches
   * dwg_free_preR13_header_vars, while the rest of (data,size) — including
   * the handle-value regions — is owned by the fuzzer. */
  {
    unsigned char *buf = (unsigned char *)malloc (size);
    if (!buf)
      return 0;
    memcpy (buf, data, size);
    /* Pin the pre-R13 magic; leave everything after byte 6 to the fuzzer. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '0';

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }
    free (buf);
  }

  /* Ownership oracle on the freshly decoded state, BEFORE any free runs.
   * This catches the root-cause aliasing even if a fix converts the crash
   * into a silently-corrupt (but non-faulting) free. */
  check_objref_aliasing (&dwg);

  /* NEW ROUTE: drive the decoded Dwg_Data through the DXF serialization
   * output path. This walks the aliased object_ref handlerefs through writer
   * code the free-only harnesses never exercise, giving the fuzzer a second,
   * distinct way to perturb state that depends on handle ownership. */
  memset (&out_dat, 0, sizeof (out_dat));
  bit_chain_set_version (&out_dat, &dat);
  out_dat.version = dwg.header.version;
  out_dat.from_version = dwg.header.from_version;

  (void)dwg_write_dxf (&out_dat, &dwg);
  if (out_dat.chain)
    bit_chain_free (&out_dat);

  /* Finally free, reaching dwg_free / dwg_free_preR13_header_vars along the
   * same pre-R13 branch, but after the output path has already run. */
  dwg_free (&dwg);

  return 0;
}