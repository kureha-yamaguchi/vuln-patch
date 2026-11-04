#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * Root cause: gf_hevc_compute_ref_list (reached via gf_hevc_parse_nalu_bs when
 * full_slice_header_parse is set) trusts rps->num_negative_pics/num_positive_pics
 * and si->num_ref_idx_l0/l1_active without bounding them against the fixed-size
 * stack arrays, and indexes with %num_poc_total without checking num_poc_total!=0.
 *
 * This harness opens a NEW route: instead of driving the generic inspect filter
 * session, it calls the public API gf_hevc_parse_nalu_bs directly on an in-memory
 * bitstream, with full_slice_header_parse forced on, so that a crafted SPS followed
 * by a crafted slice NALU reaches the vulnerable ref-list computation along a caller
 * path (direct gf_bs_new + gf_hevc_parse_nalu_bs) that no accepted harness takes.
 *
 * The fuzzer owns the raw NALU bytes (SPS RPS counts, slice ref-idx counts, slice
 * type) so it can violate the stated assumption.
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        inited = 1;
    }
}

/* Split the fuzz payload into pseudo-NALUs using a simple length framing we carve
 * ourselves: [u16 be len][len bytes] repeated. This lets the fuzzer control each
 * NALU boundary (and hence present an SPS then a slice) without us re-encoding the
 * bytes into something else - the NALU payloads are passed verbatim to the API. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 4)
        return 0;

    /* Two HEVCState instances to additionally run a metamorphic / idempotence-ish
     * oracle: parsing the SAME byte sequence twice into two fresh states must yield
     * the same number of reference POCs for each slice. A fix that merely suppresses
     * the symptom for one path (e.g. returns early) but not the other would diverge. */
    HEVCState *hevcA = (HEVCState *) gf_malloc(sizeof(HEVCState));
    HEVCState *hevcB = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevcA || !hevcB) {
        if (hevcA) gf_free(hevcA);
        if (hevcB) gf_free(hevcB);
        return 0;
    }
    memset(hevcA, 0, sizeof(HEVCState));
    memset(hevcB, 0, sizeof(HEVCState));

    /* Enable the branch that reaches gf_hevc_compute_ref_list. */
    hevcA->full_slice_header_parse = GF_TRUE;
    hevcB->full_slice_header_parse = GF_TRUE;

    size_t pos = 0;
    while (pos + 2 <= size) {
        u32 nal_len = ((u32) data[pos] << 8) | (u32) data[pos + 1];
        pos += 2;
        if (nal_len == 0)
            continue;
        if (pos + nal_len > size)
            nal_len = (u32) (size - pos);
        if (nal_len < 2) {
            pos += nal_len;
            continue;
        }

        const u8 *nal_ptr = data + pos;
        pos += nal_len;

        /* ---- state A ---- */
        {
            GF_BitStream *bs = gf_bs_new(nal_ptr, nal_len, GF_BITSTREAM_READ);
            if (bs) {
                u8 ntype = 0, tid = 0, lid = 0;
                gf_hevc_parse_nalu_bs(bs, hevcA, &ntype, &tid, &lid);
                gf_bs_del(bs);
            }
        }

        /* ---- state B (independent replay of same bytes) ---- */
        {
            GF_BitStream *bs = gf_bs_new(nal_ptr, nal_len, GF_BITSTREAM_READ);
            if (bs) {
                u8 ntype = 0, tid = 0, lid = 0;
                gf_hevc_parse_nalu_bs(bs, hevcB, &ntype, &tid, &lid);
                gf_bs_del(bs);
            }
        }

        /* Metamorphic oracle: the two identically-fed states must agree on the
         * number of reference POCs computed for the last slice. Both were driven
         * with the exact same bytes and same initial config, so any disagreement
         * indicates non-determinism / uninitialized-read in the ref-list code
         * that no sanitizer would otherwise flag as a crash. */
        if (hevcA->s_info.nb_reference_pocs != hevcB->s_info.nb_reference_pocs) {
            fprintf(stderr,
                "[oracle:hevc-reflist-determinism] nb_reference_pocs mismatch: %u vs %u\n",
                (unsigned) hevcA->s_info.nb_reference_pocs,
                (unsigned) hevcB->s_info.nb_reference_pocs);
            abort();
        }
    }

    gf_free(hevcA);
    gf_free(hevcB);
    return 0;
}