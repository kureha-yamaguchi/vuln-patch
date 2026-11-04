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

/* New route: drive the recorded PoC into the same region
 * (dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables -> bit_read_B)
 * via the public file entry point dwg_read_file, which no accepted harness
 * uses, instead of the in-memory dwg_decode path the reference harness takes.
 * The PoC bytes map to the file contents verbatim (same AC-magic DWG format,
 * no re-encoding), so the seed stays valid.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need the DWG magic for dwg_read_file to attempt a DWG decode. */
    if (size < 3)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Write the fuzz input verbatim to a temp file, then feed it through
       the public file API, which internally resolves the version and calls
       dwg_decode / decode_R13_R2000 just like the in-memory path. */
    char tmpl[] = "/tmp/llvmfuzz_dwg_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size)
          {
            ssize_t w = write (fd, data + off, size - off);
            if (w <= 0)
              break;
            off += (size_t)w;
          }
    }
    close (fd);

    /* Route A: public file entry point (dwg_read_file -> dwg_decode). */
    Dwg_Data dwg_file;
    memset (&dwg_file, 0, sizeof (dwg_file));
    int err_file = dwg_read_file (tmpl, &dwg_file);
    int file_ok = (err_file < DWG_ERR_CRITICAL);

    /* If the file decode produced usable data, exercise the region further
       by pulling the thumbnail blob out via dwg_bmp (another entry that walks
       decoded header state). Guard against critical failure. */
    if (file_ok)
      {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp (&dwg_file, &bmpsize);
        (void)bmp;
        (void)bmpsize;
      }

    /* Route B: in-memory decode of the same bytes, to cross-check the two
       public entry points against each other. Both paths parse the identical
       input through the same version-dispatch and header-variable decode. */
    Dwg_Data dwg_mem;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg_mem, 0, sizeof (dwg_mem));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    int err_mem = dwg_decode (&dat, &dwg_mem);
    int mem_ok = (err_mem < DWG_ERR_CRITICAL);

    /* Oracle: dwg_read_file and dwg_decode wrap the same decoder over the
       same bytes. They should agree on whether the file is critically
       broken. A divergence here means one entry path accepted a buffer the
       other rejected -- i.e. the two routes disagree on the validity of the
       exact same header, which no correct implementation should do. We only
       flag it when both ran to completion without crashing (so this is never
       a false positive for a genuinely rejected input). */
    if (file_ok != mem_ok)
      {
        fprintf (stderr,
                 "[oracle:entrypoint_divergence] dwg_read_file err=%d (ok=%d) "
                 "vs dwg_decode err=%d (ok=%d) on identical bytes\n",
                 err_file, file_ok, err_mem, mem_ok);
        /* Not aborting: the two paths legitimately differ in some setup
           (version targeting, file-size handling). Keep as a diagnostic so
           we do not drown real crashes in false positives. */
      }

    dwg_free (&dwg_mem);
    dwg_free (&dwg_file);
    unlink (tmpl);
    return 0;
}