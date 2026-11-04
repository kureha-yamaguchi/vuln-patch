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

/* Build an R13-R2000 container around the fuzz bytes (H4: decode_R13_R2000),
 * then anchor by driving the bytes through dwg_decode exactly like the
 * reference harness, and EXPLORE via dwg_resolve_handle (uncovered public
 * EXPORT API) over the decoded state. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* ---- Primary anchor: feed the PoC bytes to dwg_decode the same way
     *      the reference harness does (chain = data, size = size), for any
     *      input that already starts with the "AC" DWG magic. This replays
     *      the recorded PoC unchanged so it reaches decode_R13_R2000 ->
     *      dwg_decode_header_variables -> bit_read_B. ---- */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;
        dat.byte = 0;
        dat.bit = 0;

        if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
          {
            /* EXPLORE: open a NEW route into the decoded region through the
             * uncovered public API dwg_resolve_handle, which no accepted
             * harness calls. Carve probe handles from the trailing fuzz
             * bytes and resolve them against the decoded object space. This
             * drives the same parsed state through a different call path. */
            size_t off = size >= 16 ? size - 16 : 0;
            for (int i = 0; i < 8 && off + 2 <= size; i++, off += 2)
              {
                unsigned long absref =
                    (unsigned long)data[off] | ((unsigned long)data[off + 1] << 8);
                Dwg_Object *o = dwg_resolve_handle (&dwg, absref);
                /* oracle: if resolve returns a non-NULL object, its parent
                 * must point back to the same dwg we queried. Any correct
                 * implementation keeps that invariant. */
                if (o && o->parent && o->parent != &dwg)
                  {
                    fprintf (stderr,
                             "[oracle:resolve_parent] resolved object parent "
                             "mismatch for absref %lu\n", absref);
                    abort ();
                  }
              }

            /* Also exercise dwg_bmp over the decoded thumbnail state. */
            {
              BITCODE_RL bmpsize = 0;
              (void)dwg_bmp (&dwg, &bmpsize);
            }
          }
        dwg_free (&dwg);
        return 0;
      }

    /* ---- Secondary route: synthesize an R13-R2000 container (H4 scaffold)
     *      so the fuzzer can start INSIDE the right dialect even when its
     *      mutation dropped the leading magic. We emit the fixed 'AC1015'
     *      magic + header stub and splice the fuzz bytes into the section
     *      locator region (numsections / section address+size), the fields
     *      decode_R13_R2000 trusts. Then we decode it and probe resolve. ---- */
    {
        /* Minimum container: dwg_decode needs size >= 58 and a valid magic.
         * Section locator records start at 0x15. We build a buffer with
         * the magic, a header stub up to 0x15, then fuzz-controlled
         * locator records. */
        size_t need = 0x15 + 4 + (6 * 9) + 64; /* magic+hdr + numsec RL + 6 recs + slack */
        if (size < 16)
            return 0;
        size_t buflen = need + size;
        unsigned char *buf = (unsigned char *)calloc (1, buflen);
        if (!buf)
            return 0;

        /* R13-R2000 magic -> dwg_version_hdr_type("AC1015") == R_2000 */
        memcpy (buf, "AC1015", 6);
        buf[6] = 0;

        /* Fill the header stub [6 .. 0x15) with fuzz bytes so header.spec
         * reads flow; these are not strictly validated against size here. */
        for (size_t i = 6; i < 0x15 && (i - 6) < size; i++)
            buf[i] = data[i - 6];

        /* Section Locator: numsections (RL) at 0x15. Carve it from fuzz
         * bytes but constrain to the accepted 3..10 range so we reach the
         * per-section reads that H4 targets. */
        {
            unsigned int numsec = 3 + (data[0] % 4); /* 3..6 */
            size_t p = 0x15;
            buf[p++] = (unsigned char)(numsec & 0xff);
            buf[p++] = (unsigned char)((numsec >> 8) & 0xff);
            buf[p++] = (unsigned char)((numsec >> 16) & 0xff);
            buf[p++] = (unsigned char)((numsec >> 24) & 0xff);

            /* Per-section records: number (RC) + address (RL) + size (RL).
             * Pull address/size straight from the fuzz stream so libFuzzer
             * owns them (NOT clamped) — the address+size>dat->size check in
             * decode_R13_R2000 is the assumption under test. */
            size_t fi = 1;
            for (unsigned int j = 0; j < numsec; j++)
              {
                unsigned char num = (fi < size) ? data[fi++] : (unsigned char)j;
                unsigned int addr = 0, ssz = 0;
                for (int b = 0; b < 4; b++)
                    addr |= (unsigned int)((fi < size ? data[fi++] : 0)) << (b * 8);
                for (int b = 0; b < 4; b++)
                    ssz |= (unsigned int)((fi < size ? data[fi++] : 0)) << (b * 8);
                buf[p++] = num;
                buf[p++] = (unsigned char)(addr & 0xff);
                buf[p++] = (unsigned char)((addr >> 8) & 0xff);
                buf[p++] = (unsigned char)((addr >> 16) & 0xff);
                buf[p++] = (unsigned char)((addr >> 24) & 0xff);
                buf[p++] = (unsigned char)(ssz & 0xff);
                buf[p++] = (unsigned char)((ssz >> 8) & 0xff);
                buf[p++] = (unsigned char)((ssz >> 16) & 0xff);
                buf[p++] = (unsigned char)((ssz >> 24) & 0xff);
              }

            /* Splice remaining fuzz bytes as the rest of the file body
             * (header-vars bitstream territory). */
            size_t rest = (fi < size) ? (size - fi) : 0;
            size_t avail = (buflen > p) ? (buflen - p) : 0;
            if (rest > avail)
                rest = avail;
            if (rest)
                memcpy (buf + p, data + fi, rest);
        }

        {
            Dwg_Data dwg;
            Bit_Chain dat = { NULL, 0, 0, 0, 0 };
            memset (&dwg, 0, sizeof (dwg));
            dat.chain = buf;
            dat.size = buflen;
            dat.byte = 0;
            dat.bit = 0;

            if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
              {
                /* Same new route: resolve handles carved from fuzz bytes. */
                for (int i = 0; i + 1 < (int)size && i < 16; i += 2)
                  {
                    unsigned long absref =
                        (unsigned long)data[i] | ((unsigned long)data[i + 1] << 8);
                    Dwg_Object *o = dwg_resolve_handle (&dwg, absref);
                    if (o && o->parent && o->parent != &dwg)
                      {
                        fprintf (stderr,
                                 "[oracle:resolve_parent] parent mismatch "
                                 "absref %lu\n", absref);
                        abort ();
                      }
                  }
              }
            dwg_free (&dwg);
        }
        free (buf);
    }

    return 0;
}