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

/* H2: reach read_2004_section_header -> dwg_decode_header_variables -> bit_read_B
 * via dwg_decode with the R2004 (AC1018) container.
 *
 * Anchor: feed (data,size) to dwg_decode exactly as the reference harness does
 * (raw, no length prefix, no re-encode), so the recorded PoC remains a valid
 * seed. Explore: a carved control byte lets the fuzzer rewrite the 6-byte
 * version magic to 'AC1018' (R2004 path) without otherwise disturbing the
 * byte-to-API mapping. The remaining bytes (section sizes, header-vars) are
 * owned by the fuzzer.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode itself rejects < 58 bytes; mirror the reference harness
       gate (dat.size > 2 && starts with 'A','C'). Keep a tiny minimum. */
    if (size < 64)
        return 0;

    /* Make a private, NUL-terminated copy so we can optionally rewrite the
       magic field. This does NOT reslice or length-prefix the payload: the
       library still sees the same bytes at the same offsets. */
    unsigned char *buf = (unsigned char *)malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Carve one control bit from an interior byte that the R2004 decode path
       does not rely on for the branch decision (we restore the real bytes if
       the fuzzer does not opt in). We use the high bit of buf[size-1], a byte
       the version-select logic never reads, so the PoC's own bytes stay intact
       and it still drives the original AC1015 / R13_R2000 route when unset. */
    int force_r2004 = (data[size - 1] & 0x01) != 0;

    if (force_r2004)
      {
        /* Rewrite the 6-char version magic to select the R2004 branch:
           dwg_decode -> decode_R2004 -> read_2004_section_header ->
           dwg_decode_header_variables -> bit_read_* over an under-validated
           Bit_Chain position. The fuzzer owns everything after offset 6. */
        memcpy (buf, "AC1018", 6);
        /* Ensure the first-two-byte sniff ('A','C') holds (it does now). */
      }

    /* Must look like a DWG to take the dwg_decode branch, as the reference
       harness requires chain[0]=='A' && chain[1]=='C'. If a mutation broke
       that, restore the anchor's 'AC' so we still enter dwg_decode. */
    if (!(buf[0] == 'A' && buf[1] == 'C'))
      {
        buf[0] = 'A';
        buf[1] = 'C';
      }

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Drive the real public decode path. This is the same call the reference
       harness makes; the only divergence is the optional magic rewrite above,
       which steers mutations into the R2004 (H2) container while leaving the
       recorded PoC's bytes untouched on the unset path. */
    (void) dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
    free (buf);
    return 0;
}