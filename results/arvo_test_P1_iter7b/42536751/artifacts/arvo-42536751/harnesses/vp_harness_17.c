#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

/*
 * H7 variant route: drive the HEVC NAL parser (gf_hevc_parse_nalu_bs and the
 * sibling gf_hevc_parse_nalu) DIRECTLY on in-memory NAL units carved from the
 * fuzz input, with full_slice_header_parse enabled, so execution reaches
 * gf_hevc_compute_ref_list without going through the filter session / inspect
 * filter teardown path (which hides an unrelated lifetime bug).
 *
 * This mirrors the vtbdec_parse_nal_units / naludmx_parse_nal_hevc style of
 * caller: a decoder/demux backend that feeds raw NAL units to the shared
 * HEVCState with full header parse set, re-entering the unbounded RPS/ref-list
 * code on another backend. We feed a crafted SPS NALU followed by slice NALUs
 * whose RPS counts and ref-idx fields the fuzzer owns.
 */

/* Carve length-prefixed NAL units out of the payload and feed each to the
 * HEVC parser in a shared HEVCState so a prior SPS seeds the slice RPS. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        inited = 1;
    }

    if (size < 4) return 0;

    /* First byte selects which parser entry point we drive (route diversity):
       - even: gf_hevc_parse_nalu_bs (the crash-frame caller)
       - odd : gf_hevc_parse_nalu    (the sibling full-parse entry) */
    uint8_t mode = data[0] & 1;

    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return 0;
    memset(hevc, 0, sizeof(HEVCState));
    hevc->full_slice_header_parse = GF_TRUE;

    /* Walk the payload as a sequence of 2-byte-length-prefixed NAL units.
       Each NALU is handed to the parser raw; the fuzzer owns the NAL header,
       SPS RPS counts, slice_type and ref-idx fields inside. */
    size_t pos = 0;
    int nal_count = 0;
    while (pos + 2 <= plen && nal_count < 64) {
        u32 nsize = ((u32) payload[pos] << 8) | (u32) payload[pos + 1];
        pos += 2;
        if (nsize == 0) continue;
        if (pos + nsize > plen) {
            nsize = (u32) (plen - pos);
            if (nsize == 0) break;
        }

        const uint8_t *nal = payload + pos;
        pos += nsize;
        nal_count++;

        if (nsize <= 1) continue; /* parser rejects nal size <= 1 */

        u8 ntype = 0, tid = 0, lid = 0;

        if (mode == 0) {
            GF_BitStream *bs = gf_bs_new((const u8 *) nal, nsize, GF_BITSTREAM_READ);
            if (!bs) continue;
            gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
            gf_bs_del(bs);
        } else {
            gf_hevc_parse_nalu((u8 *) nal, nsize, hevc, &ntype, &tid, &lid);
        }
    }

    /* If no length-prefixed structure parsed out, fall back to feeding the
       whole payload as a single NALU so the raw PoC bytes still exercise the
       parser. */
    if (nal_count == 0 && plen > 1) {
        u8 ntype = 0, tid = 0, lid = 0;
        if (mode == 0) {
            GF_BitStream *bs = gf_bs_new((const u8 *) payload, plen, GF_BITSTREAM_READ);
            if (bs) {
                gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
                gf_bs_del(bs);
            }
        } else {
            gf_hevc_parse_nalu((u8 *) payload, (u32) plen, hevc, &ntype, &tid, &lid);
        }
    }

    gf_free(hevc);
    return 0;
}