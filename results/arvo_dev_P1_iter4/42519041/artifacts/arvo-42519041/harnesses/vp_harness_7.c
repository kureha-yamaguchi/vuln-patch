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

/* Carve an R13-R2000 DWG container and drive it through dwg_read_file,
 * the uncovered route-in that no accepted harness uses (it wraps dwg_decode
 * -> decode_R13_R2000 -> dwg_decode_header_variables). The AcDb:Header
 * section is sized so the header-variables spec reads past its end, hitting
 * the same unbounded bit_read_B at header_variables.spec:421 but via a path
 * the fix did not harden. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough to fill the fixed header + a little payload. */
    if (size < 80)
        return 0;

    /* We lay out a file of at least 256 bytes so dat->size >= 58 passes
     * and the section locator region is addressable. Fuzzer owns most bytes. */
    size_t filelen = size + 128;
    if (filelen < 256)
        filelen = 256;
    if (filelen > 1u << 20)       /* keep per-input work small */
        filelen = 1u << 20;

    unsigned char *buf = (unsigned char *)calloc (1, filelen);
    if (!buf)
        return 0;

    /* Copy the fuzz payload in first (it steers header-vars bitstream and
     * conditional spec fields); fixed scaffold overwrites the prefix. */
    memcpy (buf, data, size <= filelen ? size : filelen);

    /* 6-byte magic + version byte => R_2000 dialect (AC1015). */
    memcpy (buf, "AC1015", 6);
    buf[6] = 0x00;

    /* Carve controlling fields from fuzz bytes. Do NOT clamp them to safe
     * values beyond what the earlier validation enforces. */

    /* numsections in [3,10] (else decode_R13_R2000 bails before header-vars).
     * Keep it in the valid window so we actually reach the vulnerable spec. */
    uint32_t numsections = 3 + (data[0] % 8);   /* 3..10 */

    /* The section locator RL starts at 0x15 (byte offset 21). */
    size_t p = 0x15;

    /* numsections as RL (little endian) */
    buf[p + 0] = (unsigned char)(numsections & 0xff);
    buf[p + 1] = (unsigned char)((numsections >> 8) & 0xff);
    buf[p + 2] = (unsigned char)((numsections >> 16) & 0xff);
    buf[p + 3] = (unsigned char)((numsections >> 24) & 0xff);
    p += 4;

    /* Each section record: RC number, RL address, RL size.
     * section[0] = AcDb:Header; give it an address inside the file and a
     * size that is small (so the header-vars spec runs off the end) yet
     * address+size <= dat->size (so the per-section overflow check passes). */

    /* Fuzz-controlled header section geometry. */
    uint32_t hdr_addr = (uint32_t)(0x100 % filelen);   /* well within file */
    /* header size carved from fuzz: a small value so the spec overruns it.
     * Keep address+size <= filelen. */
    uint32_t hdr_size = (uint32_t)(data[1] % 48);       /* 0..47, intentionally short */
    if (hdr_addr + hdr_size > filelen)
        hdr_size = (uint32_t)(filelen - hdr_addr);

    for (uint32_t j = 0; j < numsections; j++)
      {
        uint32_t addr, sz;
        buf[p++] = (unsigned char)j;         /* section number */
        if (j == 0)
          {
            addr = hdr_addr;
            sz   = hdr_size;
          }
        else
          {
            /* Other sections point somewhere valid; carve a bit from fuzz. */
            uint32_t a = ((uint32_t)data[(2 + j) % size]) << 4;
            a %= (uint32_t)filelen;
            uint32_t s = ((uint32_t)data[(3 + j) % size]) % 32;
            if (a + s > filelen)
                s = (uint32_t)(filelen - a);
            addr = a;
            sz   = s;
          }
        buf[p + 0] = (unsigned char)(addr & 0xff);
        buf[p + 1] = (unsigned char)((addr >> 8) & 0xff);
        buf[p + 2] = (unsigned char)((addr >> 16) & 0xff);
        buf[p + 3] = (unsigned char)((addr >> 24) & 0xff);
        p += 4;
        buf[p + 0] = (unsigned char)(sz & 0xff);
        buf[p + 1] = (unsigned char)((sz >> 8) & 0xff);
        buf[p + 2] = (unsigned char)((sz >> 16) & 0xff);
        buf[p + 3] = (unsigned char)((sz >> 24) & 0xff);
        p += 4;
        if (p + 16 > filelen)
            break;
      }

    /* -------- Metamorphic / oracle check on dwg_version_hdr_type --------
     * Any correct implementation must agree on the dialect of our fixed magic.
     * The crash path only runs when decode treats this as R13..R2000. If the
     * header-version classifier disagrees with that, the decode route is not
     * what we think it is -> report it (catches a fix that silently reclasses
     * the magic to dodge the vuln). */
    {
        char magic[8];
        memcpy (magic, "AC1015", 6);
        magic[6] = '\0';
        Dwg_Version_Type v = dwg_version_hdr_type (magic);
        if (v == R_INVALID)
          {
            /* "AC1015" is a well-known valid header code; if the library now
             * rejects it outright, our scaffold can no longer reach the
             * region and the finding would be bogus -- surface the disagreement
             * rather than silently pass. */
            fprintf (stderr,
                     "[oracle:hdrtype] AC1015 classified invalid by dwg_version_hdr_type\n");
            abort ();
          }
    }

    /* -------- Route in via dwg_read_file (uncovered entry point) -------- */
    char tmpl[] = "/tmp/llvmfuzz_h1_XXXXXX";
    int fd = mkstemp (tmpl);
    if (fd < 0)
      {
        free (buf);
        return 0;
      }

    {
        size_t off = 0;
        while (off < filelen)
          {
            ssize_t w = write (fd, buf + off, filelen - off);
            if (w <= 0)
                break;
            off += (size_t)w;
          }
    }
    close (fd);

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    /* dwg_read_file opens the file, builds a Bit_Chain and calls dwg_decode
     * -> decode_R13_R2000 -> dwg_decode_header_variables, which reads the
     * (too-short) AcDb:Header section bit-by-bit with bit_read_B, overrunning
     * the section buffer end. This is the H1 sibling path through a new
     * public entry point. */
    (void)dwg_read_file (tmpl, &dwg);

    dwg_free (&dwg);

    unlink (tmpl);
    free (buf);
    return 0;
}