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

/* H3 variant: open a new route into dwg_decode / dwg_decode_header_variables
 * via dwg_read_file (file path, uncovered public entry point), then also
 * drive the exact PoC byte-to-API mapping through the in-memory dwg_decode
 * so the seed PoC still reaches the known region.
 *
 * The R_2007 steering happens through the input bytes themselves: when the
 * magic is 'AC1021' dwg_decode dispatches to decode_R2007 ->
 * read_2007_section_header -> dwg_decode_header_variables, exercising the
 * same unbounded bit reads on an attacker-sized section buffer.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)   /* dwg_decode rejects anything smaller */
        return 0;

    if (!g_init)
        g_init = 1;

    /* ---- NEW ROUTE: dwg_read_file on the fuzz bytes ----
     * This reaches dwg_decode through the file-based public entry point,
     * a call path no accepted harness exercises. We give it the raw bytes
     * so any R2007/R2000/R2004 dialect the mutator produces is driven
     * through the real file loader (which mmaps/reads and calls dwg_decode).
     */
    {
        char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            size_t off = 0;
            while (off < size)
              {
                ssize_t w = write (fd, data + off, size - off);
                if (w <= 0)
                    break;
                off += (size_t)w;
              }
            close (fd);
            if (off == size)
              {
                Dwg_Data dwg_file;
                memset (&dwg_file, 0, sizeof (dwg_file));
                /* dwg_read_file owns everything it allocates; free when done */
                if (dwg_read_file (tmpl, &dwg_file) < DWG_ERR_CRITICAL)
                  {
                    BITCODE_RL bmpsize = 0;
                    /* touch a decoded field via a public accessor */
                    (void)dwg_bmp (&dwg_file, &bmpsize);
                  }
                dwg_free (&dwg_file);
              }
            unlink (tmpl);
          }
    }

    /* ---- ANCHOR: exact reference-harness byte-to-API mapping ----
     * This keeps the recorded PoC valid as a seed: raw (data,size) handed
     * straight to dwg_decode via an in-memory Bit_Chain, no prefix, no
     * re-encoding. For 'AC1021' this walks decode_R2007 and the header-vars
     * spec; for the PoC's own 'AC1015' it walks decode_R13_R2000.
     */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
        dwg_free (&dwg);
      }

    return 0;
}