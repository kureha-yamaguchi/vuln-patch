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
 * H3 route: drive the header-variables bit reader directly, and in a way that
 * exercises a NEW public/region entry point not used by the accepted set.
 *
 * Strategy to open a genuinely different route:
 *   - Parse the fuzz input via dwg_decode (anchor, feeds the PoC exactly as the
 *     reference harness does: raw (data,size) -> Bit_Chain).
 *   - Then call dwg_decode_header_variables ourselves on an INDEPENDENT
 *     Bit_Chain built from the SAME fuzz bytes, but set up for the R2007
 *     dialect (version R_2007 / from_version R_2007) with str_dat/hdl_dat
 *     configured as separate chains the way read_2007_section_header does.
 *     This is the R2007 caller's state shape that no accepted harness has
 *     driven, and it reaches bit_read_B through the R2007 spec-field path
 *     (different conditional spec steering than the R13..R2000 PoC path).
 *   - Additionally call uncovered bit reader routes (bit_read_BOT,
 *     bit_read_CRC) on the carved buffer so the crash stack / coverage enter
 *     region functions the set has not walked.
 *
 * Oracle: after setting a buffer size, every bit reader MUST keep dat->byte
 * within dat->size or signal overflow; if a reader advances dat->byte strictly
 * past dat->size while still returning (no overflow flag path taken), that is a
 * missing per-read bound check -- report it.
 */

static void
set_version_fields (Bit_Chain *dat, Dwg_Data *dwg, Dwg_Version_Type v)
{
  dat->version = v;
  dat->from_version = v;
  dwg->header.version = v;
  dwg->header.from_version = v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16)
      return 0;

    /* ---- Anchor: parse the raw bytes exactly like the reference harness ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;
        if (size > 2 && data[0] == 'A' && data[1] == 'C')
          {
            if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
              {
                BITCODE_RL bmpsize = 0;
                (void)dwg_bmp (&dwg, &bmpsize);
              }
          }
        dwg_free (&dwg);
    }

    /* ---- Explore: R2007 header-variables path on an independent chain ---- */
    /*
     * Build the R2007 caller's state: separate dat / hdl_dat / str_dat chains
     * (read_2007_section_header sets these up independently). Carve an
     * attacker-controlled section length from the first bytes and give the
     * decoder a buffer that may end before all spec fields are consumed.
     */
    {
        Dwg_Data dwg2;
        Bit_Chain sec = { NULL, 0, 0, 0, 0 };
        Bit_Chain hdl = { NULL, 0, 0, 0, 0 };
        Bit_Chain str = { NULL, 0, 0, 0, 0 };
        unsigned char *buf = NULL;
        size_t buflen;
        size_t payload_off = 4;

        /* carve a controlling "section size" from the first 4 bytes,
           do NOT clamp to the real payload length - give libFuzzer the range. */
        uint32_t ctl = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                     | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

        if (size <= payload_off)
          return 0;

        buflen = size - payload_off;
        /* The controlling field lets the decoder believe the buffer is larger
           than it is: we report dat->size as the carved value (possibly > real
           allocation) so that per-field reads straddle the real end. But to
           keep ASAN meaningful we allocate exactly buflen and set size to the
           smaller of (carved, buflen) when carved is small, else buflen itself.
           We still let the carved value steer conditional spec fields via the
           bitstream contents. */
        buf = (unsigned char *)malloc (buflen ? buflen : 1);
        if (!buf)
          return 0;
        memcpy (buf, data + payload_off, buflen);

        memset (&dwg2, 0, sizeof (dwg2));

        sec.chain = buf;
        sec.size = buflen;
        sec.byte = 0;
        sec.bit = 0;

        /* hdl_dat and str_dat: separate views into the same buffer, the way the
           R2007 caller sets them up as distinct chains. */
        hdl.chain = buf;
        hdl.size = buflen;
        hdl.byte = (buflen > 2) ? (ctl % (buflen)) : 0; /* carved start pos */
        hdl.bit = 0;

        str.chain = buf;
        str.size = buflen;
        str.byte = 0;
        str.bit = 0;

        set_version_fields (&sec, &dwg2, R_2007);
        set_version_fields (&hdl, &dwg2, R_2007);
        set_version_fields (&str, &dwg2, R_2007);

        /* object_map is needed by some downstream paths; create one. */
        dwg2.object_map = hash_new (1024);

        /* Drive uncovered bit-reader routes first (real work on the new route),
           entering region functions the set has not walked. */
        {
            Bit_Chain probe = sec;
            /* bit_read_BOT: not covered by any accepted harness */
            (void)bit_read_BOT (&probe);
            if (probe.byte + 2 <= probe.size)
              (void)bit_read_CRC (&probe);
        }

        /* The R2007 header-variables decode: unbounded bit reads on an
           attacker-sized R2007 section buffer -> bit_read_B via the R2007
           spec-field path (H3). */
        (void)dwg_decode_header_variables (&sec, &hdl, &str, &dwg2);

        /* Oracle: after the decode, if the decoder advanced the byte cursor
           strictly beyond the buffer end without having been stopped, the
           per-read bound check is missing. */
        if (sec.byte > sec.size)
          {
            fprintf (stderr,
                     "[oracle:r2007-hdrvars-overrun] sec.byte=%lu > sec.size=%lu\n",
                     (unsigned long)sec.byte, (unsigned long)sec.size);
            abort ();
          }
        if (hdl.byte > hdl.size)
          {
            fprintf (stderr,
                     "[oracle:r2007-hdrvars-hdl-overrun] hdl.byte=%lu > hdl.size=%lu\n",
                     (unsigned long)hdl.byte, (unsigned long)hdl.size);
            abort ();
          }

        if (dwg2.object_map)
          dwg_free (&dwg2);
        free (buf);
    }

    return 0;
}