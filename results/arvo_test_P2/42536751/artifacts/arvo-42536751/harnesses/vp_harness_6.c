#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * Route: drive the raw HEVC NAL bytes directly through the public AV parser
 * entry points gf_hevc_parse_nalu_bs / gf_hevc_parse_nalu, which internally
 * call hevc_parse_slice_segment -> gf_hevc_compute_ref_list and
 * gf_hevc_read_sps_bs_internal -> hevc_parse_short_term_ref_pic_set (the
 * touched functions).  This is a different route into the region than the
 * inspect-filter session path used by the reference harness: here we call the
 * parser API directly with full_slice_header_parse set, so the same PoC bytes
 * exercise the ref-list computation without going through the filter graph.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;

    HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return 0;
    memset(hevc, 0, sizeof(HEVCState));

    /* enable the full slice header parse path -> gf_hevc_compute_ref_list */
    hevc->full_slice_header_parse = GF_TRUE;

    /*
     * Treat the whole input as a stream of Annex-B style NAL units separated
     * by 00 00 01 start codes.  For each NAL we both:
     *   - call gf_hevc_parse_nalu_bs via a bitstream (the crash-frame caller)
     *   - call gf_hevc_parse_nalu on the raw buffer (sibling entry)
     * Feeding SPS before slices keeps parser state consistent so the ref list
     * path can actually be reached.
     */
    u8 nut = 0, tid = 0, lid = 0;

    size_t i = 0;
    size_t nal_start = (size_t)-1;

    for (i = 0; i + 3 <= size; i++) {
        if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) {
            if (nal_start != (size_t)-1) {
                size_t nal_size = i - nal_start;
                /* trim trailing zero that may belong to next start code */
                while (nal_size > 0 && data[nal_start + nal_size - 1] == 0)
                    nal_size--;
                if (nal_size >= 2 && nal_size <= 0x00FFFFFF) {
                    GF_BitStream *bs = gf_bs_new((const u8 *)(data + nal_start),
                                                 nal_size, GF_BITSTREAM_READ);
                    if (bs) {
                        gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
                        gf_bs_del(bs);
                    }
                    gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32)nal_size,
                                       hevc, &nut, &tid, &lid);
                }
            }
            nal_start = i + 3;
            i += 2;
        }
    }

    /* last NAL (no trailing start code) */
    if (nal_start != (size_t)-1 && nal_start < size) {
        size_t nal_size = size - nal_start;
        if (nal_size >= 2 && nal_size <= 0x00FFFFFF) {
            GF_BitStream *bs = gf_bs_new((const u8 *)(data + nal_start),
                                         nal_size, GF_BITSTREAM_READ);
            if (bs) {
                gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
                gf_bs_del(bs);
            }
            gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32)nal_size,
                               hevc, &nut, &tid, &lid);
        }
    }

    /* If no start code found, treat the whole buffer as a single NAL. */
    if (nal_start == (size_t)-1 && size >= 2 && size <= 0x00FFFFFF) {
        GF_BitStream *bs = gf_bs_new((const u8 *)data, size, GF_BITSTREAM_READ);
        if (bs) {
            gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
            gf_bs_del(bs);
        }
        gf_hevc_parse_nalu((u8 *)data, (u32)size, hevc, &nut, &tid, &lid);
    }

    gf_free(hevc);
    return 0;
}