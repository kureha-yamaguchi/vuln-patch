#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

/* Drive gf_hevc_parse_nalu_bs directly with full_slice_header_parse=GF_TRUE,
 * the exact call made inside gf_inspect_dump_nalu_internal that leads into
 * gf_hevc_compute_ref_list. We open this route without the filter session so
 * the ref-list computation is exercised directly on carved NAL units. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;

    /* one HEVCState shared across all NALs so SPS/PPS parsed from earlier
     * NALs set up the state that a later slice NAL will depend on in
     * gf_hevc_compute_ref_list (st_rps, num_negative_pics, etc.) */
    HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return 0;
    memset(hevc, 0, sizeof(HEVCState));
    hevc->full_slice_header_parse = GF_TRUE;

    /* Carve the buffer into length-prefixed NAL units.
     * First byte = number of NALs (capped); then for each NAL a 2-byte
     * big-endian length, then that many payload bytes. This lets the fuzzer
     * mutate the SPS/PPS/slice sequence independently. */
    size_t pos = 0;
    u32 nb_nals = data[pos++];
    if (nb_nals == 0) nb_nals = 1;
    if (nb_nals > 32) nb_nals = 32;

    u32 n;
    for (n = 0; n < nb_nals; n++) {
        if (pos + 2 > size) break;
        u32 nlen = ((u32)data[pos] << 8) | (u32)data[pos+1];
        pos += 2;
        if (nlen < 2) nlen = 2;
        if (pos + nlen > size) nlen = (u32)(size - pos);
        if (nlen < 2) break;

        GF_BitStream *bs = gf_bs_new(data + pos, nlen, GF_BITSTREAM_READ);
        if (bs) {
            u8 nut = 0, tid = 0, lid = 0;
            /* This is the anchored call that descends into
             * hevc_parse_slice_segment -> hevc_compute_poc ->
             * gf_hevc_compute_ref_list for slice NAL types. */
            gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
            gf_bs_del(bs);
        }
        pos += nlen;
    }

    /* Also exercise the whole-buffer variant: the public gf_hevc_parse_nalu
     * (non-bs) path, re-using the same accumulated state, so a slice at the
     * tail of the raw buffer can also reach the ref-list code. */
    if (size > 2) {
        u8 nut = 0, tid = 0, lid = 0;
        /* reset full-parse flag (already set) and feed the raw remainder */
        if (pos < size) {
            u32 rem = (u32)(size - pos);
            if (rem >= 2) {
                hevc->full_slice_header_parse = GF_TRUE;
                GF_BitStream *bs2 = gf_bs_new(data + pos, rem, GF_BITSTREAM_READ);
                if (bs2) {
                    gf_hevc_parse_nalu_bs(bs2, hevc, &nut, &tid, &lid);
                    gf_bs_del(bs2);
                }
            }
        }
    }

    gf_free(hevc);
    return 0;
}