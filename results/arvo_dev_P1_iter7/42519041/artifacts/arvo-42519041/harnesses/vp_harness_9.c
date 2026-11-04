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
 * H3: obj_string_stream via the R2007 (AC1021) container path.
 *
 * Route: dwg_decode -> decode_R2007 -> read_2007_section_header /
 *        object decode -> obj_string_stream -> bit_read_B
 *
 * We keep the reference harness's byte-to-API mapping exactly for the
 * anchor (feed (data,size) straight into dwg_decode via a Bit_Chain whose
 * chain==data, size==size), so the recorded PoC remains a valid seed.
 *
 * To open the NEW route we force the version magic to AC1021 (R2007) so the
 * dispatcher takes the decode_R2007 branch (and its obj_string_stream copy
 * of the per-bit header/object reader), instead of the PoC's AC1015
 * decode_R13_R2000 branch.  The fuzzer's mutations of the remaining bytes
 * then drive the MS size / RL bitsize fields that obj_string_stream trusts.
 *
 * We avoid the unrelated pre-R13 teardown bugs by:
 *   - never driving the pre-R13 (AC1009 / "MC0.0") path (we stamp AC1021),
 *   - calling dwg_decode directly on an in-memory buffer (no dwg_read_file,
 *     no dwg_add_Document),
 *   - returning early for inputs too small to be a real R2007 container.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* dwg_decode requires at least 58 bytes; R2007 realistically far more. */
    if (size < 128)
        return 0;

    /* Must start with "AC" for the reference harness's input dispatch and
       for dwg_decode's magic check.  Reject anything that would be routed
       to the pre-R13 cleanup logic. */
    if (data[0] != 'A' || data[1] != 'C')
        return 0;

    /* Make our own mutable copy: we stamp the R2007 version magic into the
       first 6 bytes so the dispatcher takes the decode_R2007 branch and its
       obj_string_stream path, then splice the fuzz bytes verbatim after it.
       The remainder (section page headers, object map, MS size, RL bitsize)
       is left entirely under the fuzzer's control. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /* Force R2007 magic: "AC1021". The rest of the bytes stay as the fuzzer
       produced them, so the controlling fields obj_string_stream reads
       (obj->bitsize, str->size) come straight from the input. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    /* Drive the real decoder down the R2007 route.  obj_string_stream lives
       on this path and runs its own copy of the bit-reader that trusts the
       file-supplied bitsize/size. */
    int error = dwg_decode(&dat, &dwg);

    /* Only tear down state the library owns.  dwg_decode always populates
       dwg here; free it once, as the reference harness does.  We never took
       the pre-R13 path (magic forced to R2007), so no pre-R13 teardown
       runs. */
    (void)error;
    dwg_free(&dwg);

    free(buf);
    return 0;
}