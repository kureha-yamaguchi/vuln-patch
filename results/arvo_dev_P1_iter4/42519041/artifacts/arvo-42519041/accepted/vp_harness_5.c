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

/* H5: bit_read_RS CRC read in decode_R13_R2000, same root cause as bit_read_B
 * (CHK_OVERFLOW only checks offset 0, so a multi-byte read near the buffer end
 *  straddles past dat->size).
 *
 * New route: reach the region through dwg_read_file (a file-based public entry
 * point not exercised by the accepted dwg_decode-in-memory harnesses), with an
 * in-harness-built R2000 ('AC1015') container whose section table and truncated
 * length are steered by the fuzz bytes so the CRC RS read / header-var bit reads
 * sit exactly at the end of the buffer.
 */

static char g_tmpl[320] = { 0 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* Carve controlling fields from the fuzz input.
     * numsections drives the section-loop length, the section addr/size fields
     * steer where decode_R13_R2000 jumps and reads, and the total length is
     * owned by the fuzzer (via the payload slice) so the CRC read can straddle. */
    unsigned char numsections = (data[0] % 8) + 3; /* 3..10, passes bounds */
    unsigned char sect_addr_lo = data[1];
    unsigned char sect_size_lo = data[2];
    unsigned char tail_pick = data[3];

    /* Build the container. Header magic + minimal preamble up to 0x15,
     * then the section locator table, then the payload taken from fuzz bytes. */
    size_t cap = size + 512;
    unsigned char *buf = (unsigned char *)calloc (1, cap);
    if (!buf)
        return 0;
    size_t pos = 0;

    /* 0x00..0x05: version magic 'AC1015' (R2000 / R_13..R_2000 dialect) */
    memcpy (buf, "AC1015", 6);
    pos = 6;

    /* header.spec starts reading at dat->byte = 0x06 and must reach 0x15.
     * Fill 0x06..0x14 with mildly fuzzed bytes (these feed bit_read_RC/RL in
     * header.spec); keep them inside the buffer so we don't short-circuit
     * before the section table. */
    for (size_t i = 6; i < 0x15 && i < cap; i++)
        buf[i] = (i - 6 < size) ? data[(i - 6) % size] : 0;
    pos = 0x15;

    /* Section Locator Records at 0x15: RL numsections. */
    buf[pos++] = numsections;
    buf[pos++] = 0;
    buf[pos++] = 0;
    buf[pos++] = 0;

    /* For each section: RC number, RL address, RL size.
     * We place section data addresses/sizes pointing near the far end of the
     * eventual buffer so the per-section bounds check (addr+size <= dat->size)
     * can pass while the subsequent CRC RS read / header-var reads run right up
     * to the truncated end. */
    size_t table_start = pos;
    size_t table_bytes = (size_t)numsections * 9;

    /* We don't yet know final size; compute a provisional end and target the
     * header-vars section (index 0) to sit just before it. */
    size_t payload_off = table_start + table_bytes + 2 /*crc*/;
    size_t total_len = payload_off + (size > 400 ? 400 : size) + 1;
    if (total_len + 64 > cap)
        total_len = cap - 64;

    for (unsigned s = 0; s < numsections; s++)
    {
        unsigned char number = (unsigned char)(s);
        /* section 0 is AcDb:Header; aim its address at the payload area and
         * give it a size that reaches almost to end-of-buffer, so reads in
         * dwg_decode_header_variables (bit_read_B / bit_read_RS) straddle. */
        unsigned int addr, ssize;
        if (s == 0)
        {
            addr = (unsigned int)payload_off;
            /* size steered by fuzz byte but bounded so addr+size <= total_len,
             * and chosen to land the last reads at the very end. */
            unsigned int maxsz = (total_len > payload_off)
                                     ? (unsigned int)(total_len - payload_off)
                                     : 0;
            ssize = maxsz ? (sect_size_lo % (maxsz + 1)) : 0;
            if (ssize < 4 && maxsz >= 4)
                ssize = maxsz; /* keep it large enough to enter header vars */
        }
        else
        {
            addr = (unsigned int)(payload_off + (sect_addr_lo % 8));
            ssize = (sect_size_lo % 4);
            if (addr + ssize > total_len)
            {
                addr = (unsigned int)payload_off;
                ssize = 0;
            }
        }

        buf[pos++] = number;
        buf[pos++] = (unsigned char)(addr & 0xff);
        buf[pos++] = (unsigned char)((addr >> 8) & 0xff);
        buf[pos++] = (unsigned char)((addr >> 16) & 0xff);
        buf[pos++] = (unsigned char)((addr >> 24) & 0xff);
        buf[pos++] = (unsigned char)(ssize & 0xff);
        buf[pos++] = (unsigned char)((ssize >> 8) & 0xff);
        buf[pos++] = (unsigned char)((ssize >> 16) & 0xff);
        buf[pos++] = (unsigned char)((ssize >> 24) & 0xff);
    }

    /* CRC RS (2 bytes) follows the table; this is the H5 target read.
     * Leaving it near the end and making the whole buffer short means the
     * RS read / subsequent header-var bit reads walk off the end. */
    buf[pos++] = data[4 % size];
    buf[pos++] = data[5 % size];

    /* Payload: the header-variables bitstream that steers conditional spec
     * fields and the reads that overflow. Fill from fuzz bytes. */
    size_t paycopy = total_len - pos;
    for (size_t i = 0; i < paycopy && pos < total_len; i++)
        buf[pos++] = data[(6 + i) % size];

    /* Optionally truncate harder based on a fuzz byte so dat->byte sits one
     * byte before dat->size when a multi-byte read happens. The fuzzer owns
     * total length; clamp so dwg_decode's "dat->size < 58" guard is passed. */
    size_t final_len = total_len;
    {
        size_t trunc = (size_t)tail_pick * 2;
        if (trunc < final_len && (final_len - trunc) >= 64)
            final_len -= trunc;
    }

    /* Route in through the file-based public entry point dwg_read_file,
     * which the accepted in-memory harnesses do not exercise against this
     * crafted container. */
    char path[] = "/tmp/llvmfuzz_h5_XXXXXX";
    int fd = mkstemp (path);
    if (fd < 0)
    {
        free (buf);
        return 0;
    }
    ssize_t wr = write (fd, buf, final_len);
    close (fd);
    free (buf);
    if (wr != (ssize_t)final_len)
    {
        unlink (path);
        return 0;
    }

    Dwg_Data dwg;
    memset (&dwg, 0, sizeof (dwg));

    if (dwg_read_file (path, &dwg) < DWG_ERR_CRITICAL)
    {
        /* Exercise a further uncovered sibling API on the decoded state to
         * drive additional reads past the region (only on the fixed build,
         * where the decode did not crash). */
        BITCODE_RL bmpsize = 0;
        (void)dwg_bmp (&dwg, &bmpsize);
    }

    dwg_free (&dwg);
    unlink (path);
    return 0;
}