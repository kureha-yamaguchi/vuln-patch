#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/* gf_hevc_parse_sei is a public route-in into the touched gf_hevc_vvc_parse_sei,
   not called by any accepted harness. gf_hevc_parse_nalu drives SPS parsing
   through hevc_parse_short_term_ref_pic_set (the other touched function). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;

    /* A fresh HEVC parser state on the heap; HEVCState is large. */
    HEVCState *hevc = (HEVCState *) calloc(1, sizeof(HEVCState));
    if (!hevc) return 0;

    /* Enable full slice header parse so the state machine reaches
       gf_hevc_compute_ref_list / ref-pic-set logic when a slice NAL appears. */
    hevc->full_slice_header_parse = GF_TRUE;

    /* Walk the buffer as a sequence of Annex-B-ish NAL units separated by
       start codes (00 00 01). For each NAL we both (a) parse it as a NAL to
       populate SPS/PPS/slice state (exercising the short-term ref pic set
       parser and compute_ref_list), and (b) feed it to the public SEI parser
       gf_hevc_parse_sei, which routes into the patched gf_hevc_vvc_parse_sei. */

    size_t i = 0;
    size_t nal_start = (size_t)-1;

    for (i = 0; i + 2 < size; i++) {
        if (data[i] == 0x00 && data[i+1] == 0x00 && data[i+2] == 0x01) {
            size_t sc_end = i + 3;
            if (nal_start != (size_t)-1 && sc_end > nal_start) {
                size_t nal_len = i - nal_start;
                if (nal_len >= 2 && nal_len < 0x01000000) {
                    u8 nut = 0, tid = 0, lid = 0;

                    /* Route 1: full NAL parse -> may reach slice/SPS paths. */
                    gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32)nal_len,
                                       hevc, &nut, &tid, &lid);

                    /* Route 2 (NEW): public SEI entry into touched SEI parser.
                       Make a NUL-safe copy so the parser's char* buffer reads
                       stay inside an owned allocation. */
                    char *sei_buf = (char *) malloc(nal_len + 1);
                    if (sei_buf) {
                        memcpy(sei_buf, data + nal_start, nal_len);
                        sei_buf[nal_len] = 0;
                        gf_hevc_parse_sei(sei_buf, (u32)nal_len, hevc);
                        free(sei_buf);
                    }
                }
            }
            nal_start = sc_end;
            i = sc_end - 1;
        }
    }

    /* Trailing NAL (no following start code). */
    if (nal_start != (size_t)-1 && nal_start < size) {
        size_t nal_len = size - nal_start;
        if (nal_len >= 2 && nal_len < 0x01000000) {
            u8 nut = 0, tid = 0, lid = 0;
            gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32)nal_len,
                               hevc, &nut, &tid, &lid);

            char *sei_buf = (char *) malloc(nal_len + 1);
            if (sei_buf) {
                memcpy(sei_buf, data + nal_start, nal_len);
                sei_buf[nal_len] = 0;
                gf_hevc_parse_sei(sei_buf, (u32)nal_len, hevc);
                free(sei_buf);
            }
        }
    }

    /* If the input had no start codes at all, treat the whole buffer as one
       NAL so the anchored PoC bytes still drive the region directly. */
    if (nal_start == (size_t)-1 && size >= 2 && size < 0x01000000) {
        u8 nut = 0, tid = 0, lid = 0;
        gf_hevc_parse_nalu((u8 *)data, (u32)size, hevc, &nut, &tid, &lid);

        char *sei_buf = (char *) malloc(size + 1);
        if (sei_buf) {
            memcpy(sei_buf, data, size);
            sei_buf[size] = 0;
            gf_hevc_parse_sei(sei_buf, (u32)size, hevc);
            free(sei_buf);
        }
    }

    free(hevc);
    return 0;
}