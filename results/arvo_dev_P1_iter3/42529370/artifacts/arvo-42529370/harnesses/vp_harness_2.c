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
 * H3: decode_preR13_header_variables route.
 *
 * Root cause: decode_preR13 reads header variables (incl. dwg_size and the
 * section start/size fields) straight out of the file via header.spec /
 * decode_preR13_header_variables, never validating they fit the actual
 * buffer. These unchecked values are exactly what later feed the
 * entity-size computation that overflows in decode_preR13_entities.
 *
 * This harness anchors on the recorded 'AC1006' PreR13 PoC byte-for-byte
 * mapping (dat.chain = data, dat.size = size, driven through dwg_decode),
 * which is the exact mapping the reference harness used, so the recorded
 * PoC remains a valid seed. It diverges by:
 *   - reaching the region through a NEW public entry point, dwg_read_file,
 *     which writes the fuzz bytes to a temp file and drives the same
 *     dwg_decode -> decode_preR13 -> decode_preR13_header_variables chain.
 *     dwg_read_file is in the "uncovered functions to steer toward" list
 *     and is called by no accepted harness.
 *   - explicitly carving the header-variable controlling field
 *     (dwg_size, at the header-variables region of the file) from the fuzz
 *     bytes and giving libFuzzer the whole 32-bit range, so the mutator can
 *     drive decode_preR13_header_variables to see a size that exceeds the
 *     buffer without us clamping it to a safe value.
 *
 * On the vulnerable build the anchored path still reaches the known
 * overflow; on a fixed build the whole harness runs and the fuzzer gets to
 * explore header-variable parsing of truncated PreR13 files through the
 * dwg_read_file route.
 */

/* The header-variables block for PreR13 begins after the fixed header and
 * the 5 table-section headers.  decode_preR13 checks `dat->size < 0x1f0`
 * then calls decode_preR13_header_variables which reads dwg_size among
 * other RL fields.  We don't know the exact field offset, so we stamp a
 * fuzz-controlled 32-bit value into a carved offset within the
 * header-variables window.  The offset itself is fuzz-controlled too, so
 * the mutator can walk it across the whole header-variable region. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough to pass the PreR13 magic + the dat->size >= 0x1f0 gate. */
    if (size < 8)
        return 0;

    /* Build a mutable copy we can stamp header-variable fields into. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Force the PreR13 'AC1006' magic so we land in decode_preR13 and thus
     * decode_preR13_header_variables, regardless of how the first bytes get
     * mutated. The reference harness only requires chain[0]=='A',
     * chain[1]=='C'; dwg_version_hdr_type then needs a real version code. */
    static const char magic[] = "AC1006";
    size_t mlen = sizeof(magic) - 1; /* 6 */
    if (size >= mlen)
        memcpy(buf, magic, mlen);

    /* Carve a header-variable controlling field and stamp it, unclamped.
     * Use the first post-header fuzz bytes as (offset, value) so libFuzzer
     * controls which header variable is poisoned and with what 32-bit value
     * (dwg_size / section sizes feed the unclamped entity size math). */
    if (size >= 32)
    {
        /* offset chosen within the header-variables window: after the fixed
         * header area (~0x5e) and before the 0x1f0 minimum. */
        uint32_t off = ((uint32_t)buf[6] | ((uint32_t)buf[7] << 8));
        off = 0x60 + (off % 0x180); /* roughly 0x60..0x1e0 */
        uint32_t val = (uint32_t)data[(size >> 1) % size]
                       | ((uint32_t)data[(size >> 2) % size] << 8)
                       | ((uint32_t)data[(size >> 3) % size] << 16)
                       | ((uint32_t)data[(size >> 4) % size] << 24);
        if ((size_t)off + 4 <= size)
        {
            /* little-endian stamp; deliberately NOT clamped to buffer size */
            buf[off + 0] = (unsigned char)(val & 0xff);
            buf[off + 1] = (unsigned char)((val >> 8) & 0xff);
            buf[off + 2] = (unsigned char)((val >> 16) & 0xff);
            buf[off + 3] = (unsigned char)((val >> 24) & 0xff);
        }
    }

    /* Route in through dwg_read_file (new public entry point, uncovered). */
    char tmpl[] = "/tmp/llvmfuzz_h3_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
    {
        free(buf);
        return 0;
    }

    {
        size_t written = 0;
        while (written < size)
        {
            ssize_t w = write(fd, buf + written, size - written);
            if (w <= 0)
                break;
            written += (size_t)w;
        }
    }
    close(fd);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    if (dwg_read_file(tmpl, &dwg) < DWG_ERR_CRITICAL)
    {
        /* decode succeeded far enough; nothing further required for the
         * header-variable route, just tear down. */
    }
    dwg_free(&dwg);

    remove(tmpl);
    free(buf);
    return 0;
}