#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H7: drive into bit_read_BT via the entity/object stream of an R2000
 * container, reached through the file-based public entry dwg_read_file
 * (a route the accepted harnesses, which call dwg_decode directly, do
 * not take). We build an "AC1015" container in the harness and splice
 * fuzz bytes into the section locator / header-var / object-stream
 * fields, so the fuzzer starts inside the right dialect and can run the
 * cursor off the end of a truncated object stream inside BT/BD reads.
 *
 * Note: the reference harness maps (data,size) to dwg_decode's Bit_Chain
 * verbatim. We keep that mapping as the PRIMARY path (first), so the
 * recorded PoC still anchors. We additionally route the SAME bytes
 * through dwg_read_file to open the new route.
 */

static int wrote_once = 0;

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode bails if size < 58; keep a sane minimum. */
  if (size < 58)
    return 0;

  /* ---- PRIMARY (anchor) path: verbatim mapping, same as reference ----
   * This preserves the PoC's bytes-to-API mapping so the seed still
   * crashes at the known site on the vulnerable build, while on the
   * fixed build it simply decodes and returns. We do NOT re-encode.
   */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;

    if (size > 2 && data[0] == 'A' && data[1] == 'C')
      {
        /* Oracle: after decode, the cursor must never be strictly past
         * the end of the input buffer for any correct implementation. */
        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            if (dat.byte > dat.size)
              {
                fprintf (stderr,
                         "[oracle:cursor-past-end] dat.byte=%lu > dat.size=%lu\n",
                         (unsigned long)dat.byte, (unsigned long)dat.size);
                abort ();
              }
          }
        dwg_free (&dwg);
      }
  }

  /* ---- NEW ROUTE: build an R2000 container and feed it to the
   * file-based public entry dwg_read_file. This routes
   * dwg_read_file -> dwg_decode -> decode_R13_R2000 -> object map ->
   * dwg_decode_add_object -> entity spec -> bit_read_BT -> bit_read_B.
   *
   * We force the "AC1015" magic (so R13_R2000 branch is taken) but let
   * the fuzzer own the section locator table, the header-var bytes and
   * the object stream, by splicing fuzz bytes directly into the body.
   */
  {
    /* Minimum body: 6 magic bytes + some header bytes up to 0x15,
     * then at least a numsections RL and a few section records.
     * We copy the fuzz payload and overwrite only the magic, so that
     * all the section addresses/sizes, header vars and object bytes
     * come from the fuzzer (and from the mutated PoC). */
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (!buf)
      return 0;
    memcpy (buf, data, n);
    buf[n] = '\0';

    /* Force the R2000 dialect magic so decode_R13_R2000 is selected and
     * the object-stream path (where bit_read_BT lives) is reachable.
     * Do NOT clamp the controlling fields (section locators, header
     * vars, object stream) — only the 6-byte version magic. */
    if (n >= 6)
      memcpy (buf, "AC1015", 6);

    /* Write to a temp file and drive the file-based public entry. */
    {
      char tmpl[] = "/tmp/llvmfuzz_h7_XXXXXX";
      int fd = mkstemp (tmpl);
      if (fd >= 0)
        {
          ssize_t w = write (fd, buf, n);
          close (fd);
          if (w == (ssize_t)n)
            {
              Dwg_Data dwg2;
              memset (&dwg2, 0, sizeof (dwg2));
              /* dwg_read_file -> dwg_decode -> decode_R13_R2000 ->
               * entity decode -> bit_read_BT. */
              if (dwg_read_file (tmpl, &dwg2) < DWG_ERR_CRITICAL)
                {
                  /* Oracle on the file path too: any decoded object's
                   * referenced bit offsets should not have required
                   * reading past the buffer. We can only check the
                   * coarse invariant via the decoder's own state, which
                   * ASAN already guards; the main value here is the new
                   * route itself. */
                }
              dwg_free (&dwg2);
            }
          unlink (tmpl);
        }
    }

    free (buf);
  }

  (void)wrote_once;
  return 0;
}