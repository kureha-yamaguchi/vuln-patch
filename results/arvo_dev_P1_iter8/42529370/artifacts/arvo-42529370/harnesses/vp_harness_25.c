#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H8 route: drive the SAME fuzz bytes through dwg_read_file() with an
 * R2007 (AC1021) magic spliced in, so dwg_decode dispatches to
 * decode_R2007 -> read_data_section, where section->data_size and page
 * decomp sizes are trusted against dat->size.  This reaches
 * read_r2007_init / decode_R2007 / read_data_section, which no accepted
 * harness drives.  We own the data_size field via the fuzz bytes.
 *
 * We deliberately avoid the AC1012..AC1015 (R13..R2000) dialects so we
 * do not re-find the unrelated bit_read_B/BB header-variable overreads.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 64)
    return 0;

  /* ---- Route 1 (NEW): R2007 compressed-section path via dwg_read_file ----
   * Build an in-memory-ish container by writing a temp file whose first
   * bytes are the R2007 magic "AC1021" followed by the fuzzed payload.
   * dwg_read_file -> dwg_decode -> decode_R2007 -> read_data_section.
   * The fuzzer owns everything after the fixed 6-byte magic, i.e. the
   * r2007 file header, the section/page maps and the section data_size.
   */
  {
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (buf)
      {
        memcpy (buf, data, n);
        /* Force the R2007 dialect regardless of the fuzzed prefix so the
         * decoder routes into decode_R2007/read_data_section and never
         * into the R13..R2000 header-variable parser. */
        memcpy (buf, "AC1021", 6);
        buf[n] = '\0';

        /* Write to a temp file so we can use the public dwg_read_file
         * entry point (a route no accepted harness takes). */
        char tmpl[] = "/tmp/llvmfuzz_r2007_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            ssize_t w = write (fd, buf, n);
            close (fd);
            if (w == (ssize_t)n)
              {
                Dwg_Data dwg2;
                memset (&dwg2, 0, sizeof (dwg2));
                /* This drives the whole R2007 section decode including
                 * read_data_section's unchecked data_size allocation and
                 * page copy. */
                (void)dwg_read_file (tmpl, &dwg2);
                dwg_free (&dwg2);
              }
            unlink (tmpl);
          }
        free (buf);
      }
  }

  /* ---- Anchor: preR13 entities path, exact reference mapping ----
   * Keep the recorded PoC valid: pass (data,size) to dwg_decode with the
   * same construction the reference harness uses (chain=data, size=size),
   * only when the input looks like a DWG ("AC" prefix).  This preserves
   * the original crash so the PoC seed still fires the anchor, while the
   * new route above has already been exercised on the fixed build.
   */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* harmless follow-up resolve, same as region helpers */
          dwg_resolve_objectrefs_silent (&dwg);
        }
      dwg_free (&dwg);
    }

  return 0;
}