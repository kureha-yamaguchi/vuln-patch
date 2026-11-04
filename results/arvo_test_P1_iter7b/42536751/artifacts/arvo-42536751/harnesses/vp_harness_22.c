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
 * H1: direct public route into gf_hevc_parse_nalu_bs.
 *
 * We mimic exactly what gf_inspect_dump_nalu_internal does in analyze-bits
 * mode: allocate a HEVCState, set full_slice_header_parse = GF_TRUE, wrap the
 * NALU bytes in a read bitstream, and call gf_hevc_parse_nalu_bs(). To reach
 * the vulnerable gf_hevc_compute_ref_list loops we must first feed an SPS NALU
 * (so the HEVCState has an RPS parsed) and then a slice NALU. The fuzzer owns
 * the SPS RPS count bytes and the slice header ref-idx bytes; we splice its
 * bytes directly into both NALUs without re-encoding so the recorded PoC
 * stays a valid seed for mutation.
 *
 * We carve two NALU payloads from the fuzz input and pass each to the real
 * public parser. No clamping of RPS / ref-idx counts.
 */

static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }
}

/* run one NALU payload (ptr/size, raw NAL bytes starting at nal header)
 * through the public parser, matching the inspect analyze-bits path */
static void run_one_nalu(HEVCState *hevc, const u8 *ptr, u32 ptr_size)
{
    u8 type = 0, temporal_id = 0, layer_id = 0;
    GF_BitStream *bs;

    if (ptr_size <= 1) return;

    bs = gf_bs_new(ptr, ptr_size, GF_BITSTREAM_READ);
    if (!bs) return;

    /* this is the switch that gates the vulnerable ref-list computation */
    hevc->full_slice_header_parse = GF_TRUE;

    gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal_id, &layer_id);

    gf_bs_del(bs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 8)
        return 0;

    /*
     * Carve the input into two NALU chunks: an "SPS" chunk and a "slice"
     * chunk. The first byte picks the split point so the fuzzer controls
     * how many bytes feed each NALU. We do NOT inject start codes here:
     * gf_hevc_parse_nalu_bs consumes raw RBSP-ish NAL bytes (it reads the
     * 2-byte NAL header itself), so each chunk begins at a NAL header.
     *
     * The bytes that matter — SPS short-term RPS num_negative/positive pics
     * and the slice header num_ref_idx_lX_active — live inside these chunks
     * and are given to the fuzzer in full, unclamped.
     */
    u32 split = (u32)data[0] % (u32)(size - 1);
    if (split < 2) split = 2;
    if (split > size - 2) split = (u32)(size - 2);

    const u8 *sps_ptr   = data + 1;
    u32        sps_size = split;
    const u8 *slc_ptr   = data + 1 + split;
    u32        slc_size = (u32)(size - 1 - split);

    /* Allocate a HEVCState via the public API surface. We only ever touch it
     * through gf_hevc_* public functions, never freeing anything the library
     * owns internally. */
    HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return 0;
    memset(hevc, 0, sizeof(HEVCState));

    /*
     * First NALU: force the NAL type to SEQ_PARAM so the parser populates
     * an SPS (and thus an RPS) in the shared HEVCState. The HEVC NAL header
     * is 2 bytes; nal_unit_type occupies bits [1..6] of the first byte
     * (forbidden_zero_bit at bit0). GF_HEVC_NALU_SEQ_PARAM == 33.
     * We patch a local copy so the fuzzer still controls the rest.
     */
    if (sps_size >= 2) {
        u8 *sps_copy = (u8 *) gf_malloc(sps_size);
        if (sps_copy) {
            memcpy(sps_copy, sps_ptr, sps_size);
            /* nal_unit_type = 33 (SEQ_PARAM): bits 1..6 = 100001 */
            sps_copy[0] = (u8)((33 << 1) & 0x7E); /* forbidden=0, type=33 */
            sps_copy[1] = sps_ptr[1];             /* keep layer/temporal bits */
            run_one_nalu(hevc, sps_copy, sps_size);
            gf_free(sps_copy);
        }
    }

    /* capture RPS-related state after SPS parse for the invariant oracle */
    s32 last_sps = hevc->last_parsed_sps_id;

    /*
     * Second NALU: force it to be a slice (TRAIL_R == 1) so hevc_parse_slice
     * runs and, with full_slice_header_parse set, gf_hevc_compute_ref_list is
     * invoked over the RPS parsed above. This is the vulnerable path.
     */
    if (slc_size >= 2) {
        u8 *slc_copy = (u8 *) gf_malloc(slc_size);
        if (slc_copy) {
            memcpy(slc_copy, slc_ptr, slc_size);
            /* nal_unit_type = 1 (TRAIL_R): bits 1..6 = 000001 */
            slc_copy[0] = (u8)((1 << 1) & 0x7E);
            slc_copy[1] = slc_ptr[1];
            run_one_nalu(hevc, slc_copy, slc_size);
            gf_free(slc_copy);
        }
    }

    /*
     * INVARIANT ORACLE (id: hevc_refpocs_bound).
     *
     * gf_hevc_compute_ref_list pushes reference POCs into si->ref_pocs[] /
     * nb_reference_pocs. By construction of the fixed-size stack arrays and
     * the slice-type semantics, nb_reference_pocs must never exceed
     * num_ref_idx_l0_active + num_ref_idx_l1_active, and both counts must be
     * bounded by the HEVC max (16+16 per list). Any correct implementation
     * that guards the RPS counts keeps nb_reference_pocs inside the storage
     * of the ref_pocs member. If the fix merely suppressed the ASan symptom
     * but still populates an over-large count, this catches it.
     *
     * We only check relations that hold for ANY correct implementation and
     * only after a slice was actually parsed (s_info carries a valid sps).
     */
    if (hevc->s_info.sps && last_sps >= 0) {
        u32 nb = hevc->s_info.nb_reference_pocs;
        u32 l0 = hevc->s_info.num_ref_idx_l0_active;
        u32 l1 = hevc->s_info.num_ref_idx_l1_active;

        /* Upper bound the number of pushed POCs can ever be: one per active
         * ref index in each list. If more were pushed than requested, the
         * loop indexed past the intended range. */
        if (nb > l0 + l1) {
            fprintf(stderr,
                "[oracle:hevc_refpocs_bound] nb_reference_pocs=%u exceeds "
                "l0_active(%u)+l1_active(%u)\n", nb, l0, l1);
            abort();
        }
    }

    gf_free(hevc);
    return 0;
}