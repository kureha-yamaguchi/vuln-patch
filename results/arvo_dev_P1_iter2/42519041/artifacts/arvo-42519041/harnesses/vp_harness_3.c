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

/* Open a new route into decode_R13_R2000 via the file-based public entry
 * point dwg_read_file(), which no accepted harness reaches, while keeping the
 * PoC byte mapping: the raw (data,size) is handed to the decoder verbatim.
 * Also run the in-memory dwg_decode() path and cross-check parsed header
 * fields as a metamorphic oracle: two decode routes over identical bytes must
 * agree on the version they detected and the number of sections they parsed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Mirror the reference harness gate: only DWG magic reaches dwg_decode. */
    if (size < 58)
        return 0;
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* --- Route A: in-memory decode (anchor, same mapping as reference) --- */
    Dwg_Data dwg_mem;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg_mem, 0, sizeof (dwg_mem));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    int err_mem = dwg_decode (&dat, &dwg_mem);

    Dwg_Version_Type ver_mem = dwg_mem.header.from_version;
    BITCODE_RL nsec_mem = dwg_mem.header.numsections;
    int mem_ok = (err_mem < DWG_ERR_CRITICAL);

    /* --- Route B: file-based decode via dwg_read_file (new entry point) --- */
    char tmpl[] = "/tmp/llvmfuzz_dwgXXXXXX";
    int fd = mkstemp (tmpl);
    if (fd >= 0)
      {
        ssize_t w = write (fd, data, size);
        close (fd);
        if (w == (ssize_t)size)
          {
            Dwg_Data dwg_file;
            memset (&dwg_file, 0, sizeof (dwg_file));
            int err_file = dwg_read_file (tmpl, &dwg_file);

            /* Metamorphic oracle: if BOTH routes accepted the same bytes,
             * they must have detected the same file version and the same
             * section count. Any correct decoder is deterministic here. */
            if (mem_ok && err_file < DWG_ERR_CRITICAL)
              {
                if (dwg_file.header.from_version != ver_mem)
                  {
                    fprintf (stderr,
                             "[oracle:version-mismatch] mem=%d file=%d\n",
                             (int)ver_mem,
                             (int)dwg_file.header.from_version);
                    abort ();
                  }
                if (dwg_file.header.numsections != nsec_mem)
                  {
                    fprintf (stderr,
                             "[oracle:numsections-mismatch] mem=%u file=%u\n",
                             (unsigned)nsec_mem,
                             (unsigned)dwg_file.header.numsections);
                    abort ();
                  }
              }

            dwg_free (&dwg_file);
          }
        unlink (tmpl);
      }

    dwg_free (&dwg_mem);
    return 0;
}