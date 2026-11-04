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
 * H3 route: drive the recorded PoC into dwg_decode exactly as the reference
 * harness does (so the first fuzzer input reproduces the known decode path),
 * then EXPLORE a genuinely new route into the same root-cause region:
 *
 *   dwg_read_file(filename) -> dwg_decode -> decode_R2007/R2004 ->
 *       read_2007_section_header / read_2004_section_header ->
 *       dwg_decode_header_variables -> bit_read_B
 *
 * The reference harness calls dwg_decode directly on the in-memory buffer; it
 * never goes through the file entry point dwg_read_file (which no accepted
 * harness calls). By rewriting the version magic to 'AC1021' (R2007) and
 * 'AC1018' (R2004) and feeding the bytes through dwg_read_file, we exercise
 * read_2007_section_header and read_2004_section_header as additional callers
 * of dwg_decode_header_variables -- the sibling H3/H2 sites that make the same
 * unchecked dat->byte assumption.
 */

/* dwg_read_file is declared in dwg.h / decode.h; dwg_decode in decode.h */

static void run_decode_mem(const uint8_t *buf, size_t n)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    dat.chain = (unsigned char *)buf;
    dat.size = n;
    memset (&dwg, 0, sizeof (dwg));

    if (n > 2 && buf[0] == 'A' && buf[1] == 'C')
      {
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return;
          }
      }
    dwg_free (&dwg);
}

/* Write a temp file and drive it through dwg_read_file, a public entry point
 * no accepted harness uses. This reaches dwg_decode via the file route. */
static void run_decode_file(const uint8_t *buf, size_t n)
{
    char path[64];
    FILE *f;
    Dwg_Data dwg;

    snprintf (path, sizeof (path), "/tmp/h3_%d.dwg", (int)getpid());
    f = fopen (path, "wb");
    if (!f)
      return;
    if (n)
      fwrite (buf, 1, n, f);
    fclose (f);

    memset (&dwg, 0, sizeof (dwg));
    if (dwg_read_file (path, &dwg) < DWG_ERR_CRITICAL)
      {
        /* decoded far enough; nothing else to do */
      }
    dwg_free (&dwg);
    remove (path);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode bails on <58 bytes; keep same lower bound. */
    if (size < 58)
      return 0;

    /* 1) ANCHOR: feed the PoC bytes to dwg_decode exactly as the reference
     *    harness does (same (chain,size), no prefix, no re-encode). This
     *    reproduces the recorded crash path for the seed, and lets the
     *    fuzzer mutate the whole buffer. */
    run_decode_mem (data, size);

    /* 2) EXPLORE: open the R2007 (H3) and R2004 (H2) routes into
     *    read_2007/2004_section_header -> dwg_decode_header_variables.
     *    Build the variant container in-harness by splicing the fixed
     *    version magic into a mutable copy and driving it through the
     *    file entry point dwg_read_file (a route no accepted harness takes). */
    {
        unsigned char *copy = (unsigned char *)malloc (size);
        if (!copy)
          return 0;
        memcpy (copy, data, size);

        /* R2007 compressed section stream: magic 'AC1021' */
        memcpy (copy, "AC1021", 6);
        run_decode_file (copy, size);

        /* also drive the same spliced R2007 buffer in-memory, so the
         * fuzzer can reach the R2007 decoder without file-system cost */
        run_decode_mem (copy, size);

        /* R2004 section-map container: magic 'AC1018' */
        memcpy (copy, "AC1018", 6);
        run_decode_file (copy, size);
        run_decode_mem (copy, size);

        free (copy);
    }

    return 0;
}