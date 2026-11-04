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

/*
 * Route: drive the fuzzed bytes through dwg_read_file() -- the public,
 * file-based entry point into the decode region. That path builds its own
 * Bit_Chain via the library's file reader (a different setup than the
 * in-memory dwg_decode() route used by the reference harness) and then
 * flows dwg_read_file -> dwg_decode -> decode_R13_R2000 ->
 * dwg_decode_header_variables -> bit_read_B, exactly the crash chain,
 * but reached along a route no accepted harness takes.
 *
 * We anchor the PoC mapping: the raw (data,size) bytes are written verbatim
 * to the temp file (no length prefix, no re-encoding), so the recorded
 * 1014-byte "AC1015..." PoC is a valid seed for this harness.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char tmpl[] = "/tmp/llvmfuzz_dwgfile_XXXXXX";
    int fd;
    FILE *fp;
    Dwg_Data dwg;
    int error;

    /* The decoder bails out below 58 bytes; don't bother with tiny inputs. */
    if (size < 58)
        return 0;

    fd = mkstemp (tmpl);
    if (fd < 0)
        return 0;

    fp = fdopen (fd, "wb");
    if (!fp)
      {
        close (fd);
        unlink (tmpl);
        return 0;
      }

    /* Write the fuzz bytes VERBATIM -- same bytes-to-API mapping as the
       memory path, so the PoC seed stays meaningful. */
    if (fwrite (data, 1, size, fp) != size)
      {
        fclose (fp);
        unlink (tmpl);
        return 0;
      }
    fflush (fp);
    fclose (fp);

    memset (&dwg, 0, sizeof (dwg));

    /* Public file entry point. On the vulnerable build this drives the
       known crash in bit_read_B via decode_R13_R2000 along the file route.
       On the fixed build it returns and we exercise the decoded result. */
    error = dwg_read_file (tmpl, &dwg);

    if (error < DWG_ERR_CRITICAL)
      {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp;

        /* Drive decoded state through another uncovered-by-this-route sink. */
        bmp = dwg_bmp (&dwg, &bmpsize);
        (void)bmp;

        /* Oracle: dwg_bmp must not report a size that extends past the
           thumbnail buffer it was taken from. Any correct implementation
           keeps the reported bitmap size within the decoded thumbnail
           chain; a size larger than the chain means the length field was
           trusted without bounds -- the same "read a size/flag without
           checking the chain" root cause behind the bit_read_B overflow. */
        if (bmp && dwg.thumbnail.chain &&
            (unsigned long)bmpsize > dwg.thumbnail.size)
          {
            fprintf (stderr,
                     "[oracle:bmp_oob] dwg_bmp size %lu > thumbnail.size %lu\n",
                     (unsigned long)bmpsize,
                     (unsigned long)dwg.thumbnail.size);
            abort ();
          }
      }

    dwg_free (&dwg);
    unlink (tmpl);
    return 0;
}