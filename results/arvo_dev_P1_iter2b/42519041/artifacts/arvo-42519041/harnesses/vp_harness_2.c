#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 58)
        return 0;

    /* ----- 1) Exercise the bounded bit-level readers that wrap bit_read_B.
     * These share the exact overflow-boundary logic (CHK_OVERFLOW) with the
     * crash frame. A bad boundary check here is a sibling of the known bug. */
    {
        Bit_Chain bdat;
        memset (&bdat, 0, sizeof (bdat));
        /* deliberately give a small window so overflow checks get stressed */
        bdat.chain = (unsigned char *)data;
        bdat.size = size;
        bdat.byte = 0;
        bdat.bit = 0;
        bdat.from_version = R_2000;
        bdat.version = R_2000;

        /* Walk the entire buffer bit-by-bit via the sibling wrappers.
         * Each of these ends up calling bit_read_B internally. */
        while (bdat.byte < bdat.size)
          {
            unsigned long before = bit_position (&bdat);
            (void)bit_read_3B (&bdat);
            if (bdat.byte >= bdat.size) break;
            (void)bit_read_BT (&bdat);
            if (bdat.byte >= bdat.size) break;
            (void)bit_read_4BITS (&bdat);
            if (bdat.byte >= bdat.size) break;
            (void)bit_read_BLL (&bdat);
            unsigned long after = bit_position (&bdat);
            /* progress guarantee: each loop must advance position, else we
             * could spin forever on a malformed stream. */
            if (after <= before)
                break;
          }
    }

    /* ----- Only drive the decode paths for DWG-looking inputs. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* ----- 2a) In-memory decode via dwg_decode (reference route). */
    int mem_err;
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        mem_err = dwg_decode (&dat, &dwg);
        dwg_free (&dwg);
    }

    /* ----- 2b) NEW ROUTE: decode the same bytes via the public file API.
     * dwg_read_file opens the file, builds its own Bit_Chain, then calls
     * dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables ->
     * bit_read_B. This is an entry path no accepted harness takes. */
    char tmpl[] = "/tmp/llvmfuzz_dwg_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
        return 0;
    {
        size_t off = 0;
        while (off < size)
          {
            ssize_t w = write (fd, data + off, size - off);
            if (w <= 0) break;
            off += (size_t)w;
          }
    }
    close (fd);

    int file_err;
    {
        Dwg_Data dwg2;
        memset (&dwg2, 0, sizeof (dwg2));
        file_err = dwg_read_file (tmpl, &dwg2);
        dwg_free (&dwg2);
    }
    unlink (tmpl);

    /* ----- 3) Cross-path oracle: both routes feed identical bytes into the
     * same decoder. They must agree on whether the input is critically
     * broken. A disagreement means one path accepted bytes the other
     * rejected -- exactly the kind of inconsistency a symptom-only fix
     * would leave behind. */
    {
        int mem_crit  = (mem_err  >= DWG_ERR_CRITICAL);
        int file_crit = (file_err >= DWG_ERR_CRITICAL);
        if (mem_crit != file_crit)
          {
            fprintf (stderr,
                     "[oracle:decode-route-consistency] "
                     "dwg_decode crit=%d (err=0x%x) but "
                     "dwg_read_file crit=%d (err=0x%x)\n",
                     mem_crit, (unsigned)mem_err,
                     file_crit, (unsigned)file_err);
            abort ();
          }
    }

    return 0;
}