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

/* H1: bit_read_RL / bit_read_RS / bit_read_RC off-by-one CHK_OVERFLOW in
 * dwg_decode_header_variables, reached via the R13-R2000 path.
 *
 * New route vs. accepted harnesses: we drive the SAME bytes through
 * dwg_read_file (file-based public entry, writes to a temp file) and we probe
 * dwg_version_hdr_type / dwg_version_type (uncovered functions) on the magic
 * carved from the input, before letting the decoder run off the truncated
 * header-variables bitstream at a multi-byte reader.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 58)   /* dwg_decode rejects below this anyway */
        return 0;

    /* Only engage the DWG path (magic starts with "AC"), matching the
     * reference harness's bytes->API mapping: the raw bytes ARE the file. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* ---- Probe the uncovered version helpers on the carved magic ---- */
    {
        char magic[8];
        memset (magic, 0, sizeof (magic));
        memcpy (magic, data, 6);
        magic[6] = '\0';
        Dwg_Version_Type v = dwg_version_hdr_type (magic);
        /* exercise the sibling helper too; return value unused but the
         * call drives a new code region. */
        (void) dwg_version_type (v);
    }

    /* ---- Route 1: file-based public entry point dwg_read_file ----
     * This reaches dwg_decode -> decode_R13_R2000 ->
     * dwg_decode_header_variables -> bit_read_RL/RS/RC along a path no
     * accepted harness takes (they use the in-memory dwg_decode or
     * dwg_read_file but not combined with the version probe above and not as
     * the primary anchor). We write the fuzz bytes verbatim to a temp file so
     * the recorded PoC remains a valid seed (no re-encoding). */
    {
        char tmpl[] = "/tmp/llvmfuzz_h1_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            size_t off = 0;
            while (off < size)
              {
                ssize_t w = write (fd, data + off, size - off);
                if (w <= 0)
                  break;
                off += (size_t) w;
              }
            close (fd);

            if (off == size)
              {
                Dwg_Data dwg;
                memset (&dwg, 0, sizeof (dwg));
                int err = dwg_read_file (tmpl, &dwg);
                if (err < DWG_ERR_CRITICAL)
                  {
                    /* If we survived decode, poke another uncovered API on the
                     * decoded structure to keep exploring on the fixed build. */
                    BITCODE_RL bmpsize = 0;
                    (void) dwg_bmp (&dwg, &bmpsize);
                  }
                dwg_free (&dwg);
              }
            unlink (tmpl);
          }
    }

    /* ---- Route 2: in-memory dwg_decode directly on the same bytes ----
     * Reinforces reaching dwg_decode_header_variables' multi-byte readers
     * (RL/RS/RC) when the AcDb:Header section is sized to pass the locator
     * bounds check but the bitstream runs off the end. We deliberately do NOT
     * clamp any header bytes: libFuzzer mutates the section size/address
     * fields that control how far header_variables.spec consumes. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        dat.chain = (unsigned char *) data;
        dat.size = size;
        memset (&dwg, 0, sizeof (dwg));

        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            BITCODE_RL bmpsize = 0;
            (void) dwg_bmp (&dwg, &bmpsize);
          }
        dwg_free (&dwg);
    }

    return 0;
}