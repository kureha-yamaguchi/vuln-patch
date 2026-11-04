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

/* H4: dwg_add_handleref ownership assumption.
 *
 * dwg_add_handleref() returns a Dwg_Object_Ref that it has ALSO inserted into
 * dwg->object_ref[]. Callers that keep the returned pointer in a second owning
 * field assume single ownership; dwg_free() frees every object_ref[] entry and
 * then (for pre-R13) frees header-var handles too, double-freeing an aliased
 * ref. We drive the PoC bytes through the real pre-R13 decode (anchor), then
 * exercise dwg_add_handleref() as a public producer and let its result alias a
 * second owner before dwg_free() runs. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* Carve the DWG container: force the pre-R13 dialect so the library takes
   * the dwg->header.version < R_13 branch in dwg_free. We keep the reference
   * harness bytes-to-API mapping (pass the buffer straight to dwg_decode via a
   * Bit_Chain), but we splice the "AC1010" magic in front so the fuzzer starts
   * inside the right dialect even when it mutates later bytes. */
  if (size < 8)
    return 0;

  /* Build an in-memory buffer: fixed magic + fuzzer-owned remainder.
   * The remainder carries the handle-bearing fields the fuzzer controls. */
  unsigned char *buf;
  size_t buflen = size;
  buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[buflen] = '\0';

  /* Anchor the dialect: overwrite the first 6 bytes with the pre-R13 magic.
   * This matches the PoC ("AC1010 ") while leaving every other byte, including
   * the parsed handle values (the 0xffffffff fields), under fuzzer control. */
  memcpy (buf, "AC1010", 6);

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;

  /* Only decode if the signature path is taken (mirror reference harness). */
  if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
    {
      free (buf);
      return 0;
    }

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: exercise dwg_add_handleref() directly, the public producer that
   * both allocates a ref and registers it into dwg->object_ref[]. We carve the
   * handle value and code/size from fuzz bytes so the fuzzer owns exactly the
   * controlling fields of H4 and is never clamped to safe values. */
  {
    size_t off = size >= 20 ? 12 : 0;
    BITCODE_H ref;
    int code;
    unsigned long absval;

    code = (int)(buf[off] & 0x0f);
    absval = ((unsigned long)buf[(off + 1) % buflen] << 24)
             | ((unsigned long)buf[(off + 2) % buflen] << 16)
             | ((unsigned long)buf[(off + 3) % buflen] << 8)
             | ((unsigned long)buf[(off + 4) % buflen]);

    /* dwg_add_handleref inserts ref into dwg->object_ref and returns it.
     * We deliberately do NOT deep-copy; the returned pointer now lives both in
     * object_ref[] and (if we stash it) in a second owner, exactly the
     * single-ownership assumption H4 names. Passing obj=NULL keeps this at the
     * global-table producer level. */
    ref = dwg_add_handleref (&dwg, code, (BITCODE_RLL)absval, NULL);

    /* Drive a second add so two refs with potentially identical absolute
     * handle values are registered, probing whether the producer dedups or
     * aliases. The fuzzer varies the value via its mutations. */
    if (ref)
      {
        (void)dwg_add_handleref (&dwg, (int)((buf[off] >> 4) & 0x0f),
                                 (BITCODE_RLL)absval, NULL);
      }
  }

  /* Now tear down: dwg_free walks object_ref[] and (pre-R13) the header vars,
   * reaching the aliased double-free if ownership was violated by any of the
   * handle-bearing fields the fuzzer controlled, including the add_handleref
   * products above. */
  dwg_free (&dwg);
  free (buf);
  return 0;
}