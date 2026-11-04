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

/* H4: reach decode_R13_R2000 via the public file loader (dwg_read_file),
 * a route no accepted harness takes. We build an AC1015 (R_2000) container
 * in-harness: a 0x15-byte header area whose byte 0x06 onward feeds header.spec,
 * then the section-locator records at 0x15. The section count/address/size
 * fields are carved from the fuzz bytes with their full range left open, and
 * the file is deliberately short so the per-field RL/RC reads in the locator
 * loop and the following header-variables spec straddle the buffer end -
 * the same missing per-read bound as the recorded crash, hit along a
 * different entry path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough to reach and exercise the locator loop. */
    if (size < 32)
        return 0;

    /* numsections carved from first fuzz byte, clamped into the accepted
     * range 3..10 so decode_R13_R2000 proceeds into the locator loop
     * rather than bailing early. The address/size fields are left fully
     * attacker-controlled. */
    unsigned int numsections = 3 + (data[0] % 8); /* 3..10 */

    /* 0x15 header prefix + 4 (numsections RL) + 9 per section + 2 CRC,
     * but we intentionally allow truncation, so compute a nominal full
     * size and then let the fuzz payload decide the actual trailing bytes. */
    size_t prefix = 0x15;
    size_t locator_off = prefix + 4;
    size_t need = locator_off + (size_t)numsections * 9 + 2;

    /* Build the container. Cap to keep per-input work small. */
    size_t cap = need + size;
    if (cap > 65536)
        cap = 65536;
    unsigned char *buf = (unsigned char *)calloc (1, cap + 1);
    if (!buf)
        return 0;

    /* Magic for R_2000 (AC1015). dwg_version_hdr_type maps this to R_2000,
     * so dwg_decode takes the VERSIONS(R_13,R_2000) -> decode_R13_R2000 branch. */
    memcpy (buf, "AC1015", 6);
    buf[6] = 0x00;

    /* header.spec reads from byte 0x06 up to 0x15. Seed those bytes with
     * fuzz data so conditional header fields vary; leave the magic intact. */
    {
        size_t i;
        size_t src = 1; /* data[0] already used for numsections */
        for (i = 7; i < prefix && src < size; i++, src++)
            buf[i] = data[src];
    }

    /* numsections as RL at 0x15 (little-endian). */
    buf[locator_off + 0] = (unsigned char)(numsections & 0xff);
    buf[locator_off + 1] = (unsigned char)((numsections >> 8) & 0xff);
    buf[locator_off + 2] = (unsigned char)((numsections >> 16) & 0xff);
    buf[locator_off + 3] = (unsigned char)((numsections >> 24) & 0xff);

    /* Fill the section-locator records (number RC, address RL, size RL)
     * straight from the remaining fuzz bytes. Full range: the fuzzer may
     * set address/size so that address+size is within dat->size (passing the
     * overflow gate) yet the header-vars spec reads past the real payload. */
    {
        size_t pos = locator_off + 4;
        size_t src = prefix; /* reuse remaining fuzz bytes */
        unsigned int j;
        for (j = 0; j < numsections; j++)
          {
            unsigned char rec[9];
            size_t k;
            for (k = 0; k < 9; k++)
              {
                rec[k] = (src < size) ? data[src] : 0x00;
                src++;
              }
            if (pos + 9 <= cap)
              {
                memcpy (buf + pos, rec, 9);
                pos += 9;
              }
          }

        /* Splice any leftover fuzz payload after the locator records so the
         * section bodies (header-vars bitstream) are attacker-shaped, up to
         * cap. This is what steers the conditional spec fields. */
        while (pos < cap && src < size)
          buf[pos++] = data[src++];

        /* Determine the actual file length we hand to the loader. Let the
         * fuzzer truncate via the low bits of data[1]: dat->size may end
         * before all header-vars fields are consumed (the H4 condition). */
        size_t actual = locator_off + 4 + (size_t)numsections * 9 + 2;
        if (actual > cap)
          actual = cap;
        /* Shrink by a fuzz-controlled amount to force mid-field end. */
        {
            unsigned char shrink = (size > 1) ? data[1] : 0;
            size_t cut = (size_t)shrink;
            if (cut < actual && actual - cut >= 58) /* dwg_decode min */
                actual = actual - cut;
            else if (actual > (size_t)pos)
                actual = pos;
        }
        if (actual < 58)
          actual = (cap >= 58) ? 58 : cap;

        /* dwg_read_file wants a real file. Write the crafted container and
         * drive it through the public file-loading entry point - a route the
         * reference harness (which calls dwg_decode directly) never takes. */
        char tmpl[] = "/tmp/llvmfuzz_h4_XXXXXX";
        int fd = mkstemp (tmpl);
        if (fd < 0)
          {
            free (buf);
            return 0;
          }
        if (write (fd, buf, actual) != (ssize_t)actual)
          {
            close (fd);
            unlink (tmpl);
            free (buf);
            return 0;
          }
        close (fd);

        {
            Dwg_Data dwg;
            memset (&dwg, 0, sizeof (dwg));
            /* This calls dwg_decode -> decode_R13_R2000 -> (per-section)
             * dwg_decode_header_variables -> bit_read_B, exactly the H4
             * region, but reached through dwg_read_file. */
            (void)dwg_read_file (tmpl, &dwg);
            dwg_free (&dwg);
        }

        unlink (tmpl);
    }

    free (buf);
    return 0;
}