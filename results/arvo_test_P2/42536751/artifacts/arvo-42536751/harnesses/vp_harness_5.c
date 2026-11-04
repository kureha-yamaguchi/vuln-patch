#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * New route into the touched region.
 *
 * Instead of going through the filter-session / inspect filter (the route the
 * reference harness and all accepted harnesses already cover), we call the
 * public HEVC NAL parsing API directly:
 *
 *    gf_hevc_parse_nalu_bs()  (public, GF_EXPORT)
 *        -> hevc_parse_slice_segment() -> hevc_compute_poc()
 *        -> gf_hevc_compute_ref_list()           [crash frame]
 *        -> gf_hevc_read_sps_bs_internal()
 *             -> hevc_parse_short_term_ref_pic_set()  [touched by fix]
 *
 * We force hevc->full_slice_header_parse = GF_TRUE so the ref-list computation
 * path (the heap-buffer-overflow site) actually runs.
 *
 * The PoC seed carries HEVC NAL data; we split the fuzzer bytes into NAL units
 * using Annex-B style start codes if present, otherwise feed the whole buffer,
 * so a mutated PoC still reaches the same parser.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return 0;
    memset(hevc, 0, sizeof(HEVCState));

    /* enable the deep slice-header parse path -> gf_hevc_compute_ref_list */
    hevc->full_slice_header_parse = GF_TRUE;

    /* Walk the buffer looking for Annex-B start codes (00 00 01 / 00 00 00 01).
       Each NAL unit between start codes is handed to the public parser. */
    size_t i = 0;
    size_t nal_start = (size_t)-1;
    int found_any = 0;

    while (i + 3 <= size) {
        int is_sc3 = (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1);
        int is_sc4 = (i + 4 <= size && data[i] == 0 && data[i+1] == 0 &&
                      data[i+2] == 0 && data[i+3] == 1);
        if (is_sc3 || is_sc4) {
            size_t sc_len = is_sc4 ? 4 : 3;
            if (nal_start != (size_t)-1 && i > nal_start) {
                u32 nal_size = (u32)(i - nal_start);
                u8 nut = 0, tid = 0, lid = 0;
                found_any = 1;
                /* public, exported entry point into the touched region */
                gf_hevc_parse_nalu((u8 *)(data + nal_start), nal_size,
                                   hevc, &nut, &tid, &lid);
            }
            i += sc_len;
            nal_start = i;
            continue;
        }
        i++;
    }

    /* trailing NAL after the last start code */
    if (nal_start != (size_t)-1 && size > nal_start) {
        u32 nal_size = (u32)(size - nal_start);
        u8 nut = 0, tid = 0, lid = 0;
        found_any = 1;
        gf_hevc_parse_nalu((u8 *)(data + nal_start), nal_size,
                           hevc, &nut, &tid, &lid);
    }

    /* If no start codes were present, treat the whole buffer as one NAL so a
       raw/mutated PoC still exercises the parser via the bitstream variant. */
    if (!found_any) {
        GF_BitStream *bs = gf_bs_new(data, size, GF_BITSTREAM_READ);
        if (bs) {
            u8 nut = 0, tid = 0, lid = 0;
            gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
            gf_bs_del(bs);
        }
    }

    gf_free(hevc);
    return 0;
}