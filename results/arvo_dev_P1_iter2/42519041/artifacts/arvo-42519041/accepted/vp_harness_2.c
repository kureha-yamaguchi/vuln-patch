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

/* Route in through dwg_read_file (the public file-loading entry point),
 * which internally invokes dwg_decode -> decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B / bit_read_BB / bit_read_3B.
 * This exercises the same root cause (unchecked bit-chain reads during
 * header-variable decoding) along a different entry path than the
 * in-memory dwg_decode harness, including the file-read buffer sizing. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need a plausible DWG magic to get past the version gate and into
     * the R13-R2000 decoder region. dwg_decode requires size >= 58. */
    if (size < 58)
        return 0;
    /* Only bother when it looks like a DWG header ("AC..") — otherwise
     * dwg_read_file routes elsewhere and we waste cycles. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Write the fuzzed bytes verbatim to a temp file (no re-encoding),
     * preserving the PoC's bytes-to-API mapping. */
    char tmpl[] = "/tmp/llvmfuzz_dwgXXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size)
          {
            ssize_t w = write (fd, data + off, size - off);
            if (w <= 0)
              {
                close (fd);
                unlink (tmpl);
                return 0;
              }
            off += (size_t)w;
          }
    }
    close (fd);

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* Public file entry point: reads the file into a Bit_Chain and calls
     * dwg_decode. This drives the same header-variable decode region via
     * the file-load path the in-memory harness never exercises. */
    int error = dwg_read_file (tmpl, &dwg);

    if (error < DWG_ERR_CRITICAL)
      {
        /* Secondary route: probe the decoded thumbnail accessor, another
         * public API over the same freshly-decoded Dwg_Data. */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
      }

    dwg_free (&dwg);
    unlink (tmpl);
    return 0;
}