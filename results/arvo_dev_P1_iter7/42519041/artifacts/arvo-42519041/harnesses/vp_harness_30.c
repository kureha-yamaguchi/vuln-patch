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

/* Candidate version magics selecting different decode_* branches.
   AC1021 => R2007 (read_2007_section_header), AC1018 => R2004,
   AC1024/AC1027 => R2010+ (read_2004_section_header). */
static const char *const magics[] = {
  "AC1021", /* R2007  -> read_2007_section_header  (H2, assigned) */
  "AC1024", /* R2010  -> read_2004_section_header  (H1 neighbour) */
  "AC1027", /* R2013  -> read_2004_section_header  */
  "AC1018", /* R2004  -> read_2004_section_header  */
  "AC1032", /* R2018  */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 64)
    return 0;

  /* ---- Route A (NEW): drive the same bytes, re-stamped into the R2007/R2010
     dialect, through dwg_read_file (a public entry point no accepted harness
     calls). This reaches decode_R2007 -> read_r2007_meta_data ->
     read_2007_section_header -> dwg_decode_header_variables -> bit_read_B,
     an innermost path distinct from the R2000 anchor. */
  {
    /* Carve the dialect selector from a fuzz byte so libFuzzer can steer
       across the R2007 / R2010 / R2004 header-variable decoders. */
    uint8_t sel = data[6] % (uint8_t)(sizeof (magics) / sizeof (magics[0]));

    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        memcpy (copy, data, size);
        /* Rewrite the 6-byte version magic; everything after (including the
           section-page/map size fields the R2007 reader trusts) stays owned
           by the fuzzer. */
        memcpy (copy, magics[sel], 6);

        char tmpl[] = "/tmp/lfzr2007_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd >= 0)
          {
            ssize_t wr = write (fd, copy, size);
            close (fd);
            if (wr == (ssize_t)size)
              {
                Dwg_Data dwg;
                memset (&dwg, 0, sizeof (dwg));
                /* dwg_read_file: public API, opens the file, builds a
                   Bit_Chain, and dispatches to dwg_decode internally. */
                (void)dwg_read_file (tmpl, &dwg);
                dwg_free (&dwg);
              }
            unlink (tmpl);
          }
        free (copy);
      }
  }

  /* ---- Route B (ANCHOR): feed the PoC bytes to dwg_decode exactly as the
     reference harness does, so the seeded PoC still reaches its site on the
     vulnerable build. Only taken for the AC-prefixed DWG inputs. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data; /* no re-encoding, no length prefix */
      dat.size = size;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* harmless deeper poke, exercised only when decode succeeded */
          BITCODE_RL bsz = 0;
          (void)dwg_bmp (&dwg, &bsz);
        }
      dwg_free (&dwg);
    }

  return 0;
}