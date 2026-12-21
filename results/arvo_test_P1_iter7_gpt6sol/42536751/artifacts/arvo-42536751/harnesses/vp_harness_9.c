#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    u8 bytes[4096];
    size_t bits;
    int overflow;
} NalWriter;

static void put_bits(NalWriter *w, u32 value, unsigned count)
{
    unsigned i;
    for (i = count; i; --i) {
        if (w->bits >= sizeof(w->bytes) * 8) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1U)
            w->bytes[w->bits / 8] |= (u8)(0x80U >> (w->bits % 8));
        ++w->bits;
    }
}

static void put_ue(NalWriter *w, u32 value)
{
    u32 code = value + 1;
    unsigned width = 0, i;

    for (i = code; i; i >>= 1)
        ++width;
    put_bits(w, 0, width - 1);
    put_bits(w, code, width);
}

static void finish_nal(NalWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits % 8)
        put_bits(w, 0, 1);
}

static void nal_header(NalWriter *w, u8 type)
{
    put_bits(w, type, 7);
    put_bits(w, 0, 6); /* nuh_layer_id */
    put_bits(w, 1, 3); /* nuh_temporal_id_plus1 */
}

static void profile_tier_level(NalWriter *w)
{
    put_bits(w, 0, 2);          /* general_profile_space */
    put_bits(w, 0, 1);          /* general_tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000U, 32);
    put_bits(w, 1, 1);          /* progressive_source_flag */
    put_bits(w, 0, 1);          /* interlaced_source_flag */
    put_bits(w, 0, 1);          /* non_packed_constraint_flag */
    put_bits(w, 1, 1);          /* frame_only_constraint_flag */
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);
    put_bits(w, 120, 8);        /* general_level_idc */
}

static void make_vps(NalWriter *w)
{
    nal_header(w, GF_HEVC_NALU_VID_PARAM);
    put_bits(w, 0, 4);
    put_bits(w, 1, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    put_bits(w, 0xffff, 16);
    profile_tier_level(w);
    put_bits(w, 1, 1); /* vps_sub_layer_ordering_info_present_flag */
    put_ue(w, 16);     /* vps_max_dec_pic_buffering_minus1 */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6); /* vps_max_layer_id */
    put_ue(w, 0);      /* vps_num_layer_sets_minus1 */
    put_bits(w, 0, 1); /* vps_timing_info_present_flag */
    put_bits(w, 0, 1); /* vps_extension_flag */
    finish_nal(w);
}

/* The first RPS is the reference used by an inter-RPS-predicted B slice. */
static void make_sps(NalWriter *w, unsigned negative, unsigned positive)
{
    unsigned i;

    nal_header(w, GF_HEVC_NALU_SEQ_PARAM);
    put_bits(w, 0, 4); /* sps_video_parameter_set_id */
    put_bits(w, 0, 3); /* sps_max_sub_layers_minus1 */
    put_bits(w, 1, 1);
    profile_tier_level(w);
    put_ue(w, 0);      /* sps_seq_parameter_set_id */
    put_ue(w, 1);      /* chroma_format_idc */
    put_ue(w, 64);     /* width */
    put_ue(w, 64);     /* height */
    put_bits(w, 0, 1); /* conformance_window_flag */
    put_ue(w, 0);      /* bit_depth_luma_minus8 */
    put_ue(w, 0);      /* bit_depth_chroma_minus8 */
    put_ue(w, 4);      /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bits(w, 1, 1); /* sps_sub_layer_ordering_info_present_flag */
    put_ue(w, 16);     /* sps_max_dec_pic_buffering_minus1 */
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);      /* log2_min_luma_coding_block_size_minus3 */
    put_ue(w, 3);      /* log2_diff_max_min_luma_coding_block_size */
    put_ue(w, 0);      /* log2_min_luma_transform_block_size_minus2 */
    put_ue(w, 3);      /* log2_diff_max_min_luma_transform_block_size */
    put_ue(w, 0);      /* max_transform_hierarchy_depth_inter */
    put_ue(w, 0);      /* max_transform_hierarchy_depth_intra */
    put_bits(w, 0, 1); /* scaling_list_enabled_flag */
    put_bits(w, 0, 1); /* amp_enabled_flag */
    put_bits(w, 0, 1); /* sample_adaptive_offset_enabled_flag */
    put_bits(w, 0, 1); /* pcm_enabled_flag */

    put_ue(w, 1);      /* num_short_term_ref_pic_sets */
    put_ue(w, negative);
    put_ue(w, positive);
    for (i = 0; i < negative + positive; ++i) {
        put_ue(w, 0);      /* delta_poc_minus1 */
        put_bits(w, 1, 1); /* used_by_curr_pic_flag */
    }

    put_bits(w, 0, 1); /* long_term_ref_pics_present_flag */
    put_bits(w, 0, 1); /* sps_temporal_mvp_enabled_flag */
    put_bits(w, 0, 1); /* strong_intra_smoothing_enabled_flag */
    put_bits(w, 0, 1); /* vui_parameters_present_flag */
    put_bits(w, 0, 1); /* sps_extension_present_flag */
    finish_nal(w);
}

static void make_pps(NalWriter *w)
{
    nal_header(w, GF_HEVC_NALU_PIC_PARAM);
    put_ue(w, 0);      /* pps_pic_parameter_set_id */
    put_ue(w, 0);      /* pps_seq_parameter_set_id */
    put_bits(w, 0, 1); /* dependent_slice_segments_enabled_flag */
    put_bits(w, 0, 1); /* output_flag_present_flag */
    put_bits(w, 0, 3); /* num_extra_slice_header_bits */
    put_bits(w, 0, 1); /* sign_data_hiding_enabled_flag */
    put_bits(w, 0, 1); /* cabac_init_present_flag */
    put_ue(w, 0);      /* num_ref_idx_l0_default_active_minus1 */
    put_ue(w, 0);      /* num_ref_idx_l1_default_active_minus1 */
    put_ue(w, 0);      /* init_qp_minus26, signed Exp-Golomb zero */
    put_bits(w, 0, 1); /* constrained_intra_pred_flag */
    put_bits(w, 0, 1); /* transform_skip_enabled_flag */
    put_bits(w, 0, 1); /* cu_qp_delta_enabled_flag */
    put_ue(w, 0);      /* pps_cb_qp_offset */
    put_ue(w, 0);      /* pps_cr_qp_offset */
    put_bits(w, 0, 1); /* pps_slice_chroma_qp_offsets_present_flag */
    put_bits(w, 0, 1); /* weighted_pred_flag */
    put_bits(w, 0, 1); /* weighted_bipred_flag */
    put_bits(w, 0, 1); /* transquant_bypass_enabled_flag */
    put_bits(w, 0, 1); /* tiles_enabled_flag */
    put_bits(w, 0, 1); /* entropy_coding_sync_enabled_flag */
    put_bits(w, 0, 1); /* pps_loop_filter_across_slices_enabled_flag */
    put_bits(w, 0, 1); /* deblocking_filter_control_present_flag */
    put_bits(w, 0, 1); /* pps_scaling_list_data_present_flag */
    put_bits(w, 0, 1); /* lists_modification_present_flag */
    put_ue(w, 0);      /* log2_parallel_merge_level_minus2 */
    put_bits(w, 0, 1); /* slice_segment_header_extension_present_flag */
    put_bits(w, 0, 1); /* pps_extension_present_flag */
    finish_nal(w);
}

static void make_b_slice(NalWriter *w, const uint8_t *data, size_t size,
                         unsigned reference_count)
{
    unsigned j;

    nal_header(w, GF_HEVC_NALU_SLICE_TRAIL_R);
    put_bits(w, 1, 1); /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);      /* slice_pic_parameter_set_id */
    put_ue(w, 0);      /* slice_type: B */
    put_bits(w, 1, 8); /* slice_pic_order_cnt_lsb */

    put_bits(w, 0, 1); /* short_term_ref_pic_set_sps_flag */
    put_bits(w, 1, 1); /* inter_ref_pic_set_prediction_flag */
    put_ue(w, 0);      /* delta_idx_minus1: predict from SPS RPS 0 */
    put_bits(w, data[2] & 1U, 1); /* delta_rps_sign */
    put_ue(w, data[3]);           /* abs_delta_rps_minus1 */

    for (j = 0; j <= reference_count; ++j) {
        /* Keep at least one current reference; leave the remaining flags
           independently mutable, including the extra predicted picture. */
        unsigned used = (j == 0) || (data[4 + j % (size - 4)] != 0);
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, 1, 1); /* use_delta_flag */
    }

    put_bits(w, 0, 1); /* num_ref_idx_active_override_flag */
    put_bits(w, 0, 1); /* mvd_l1_zero_flag */
    put_ue(w, 0);      /* five_minus_max_num_merge_cand */
    put_ue(w, 0);      /* slice_qp_delta */
    finish_nal(w);
}

static s32 parse_nal(NalWriter *w, HEVCState *state)
{
    GF_BitStream *bs;
    u8 type = 0, temporal_id = 0, layer_id = 0;
    s32 result;

    if (w->overflow)
        return -1;
    bs = gf_bs_new(w->bytes, w->bits / 8, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &type, &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

static void probe_predicted_rps(const uint8_t *data, size_t size,
                                unsigned negative, unsigned positive)
{
    NalWriter w;
    HEVCState *state = (HEVCState *)calloc(1, sizeof(HEVCState));
    if (!state)
        return;

    memset(&w, 0, sizeof(w));
    make_vps(&w);
    (void)parse_nal(&w, state);

    memset(&w, 0, sizeof(w));
    make_sps(&w, negative, positive);
    if (parse_nal(&w, state) < 0)
        goto done;

    memset(&w, 0, sizeof(w));
    make_pps(&w);
    if (parse_nal(&w, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    memset(&w, 0, sizeof(w));
    make_b_slice(&w, data, size, negative + positive);
    (void)parse_nal(&w, state);

done:
    free(state);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    GF_Err error;
    GF_FilterSession *fs;
    FILE *fp;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact file mapping for the seed. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        (void)gf_fs_load_source(fs, filename, NULL, NULL, &error);
        (void)gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &error);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 5)
        return 0;

    /* A valid prior RPS can yield a seventeenth picture through prediction. */
    probe_predicted_rps(data, size, 16, 0);

    /* Also expose the complete byte ranges of both source RPS counts. */
    probe_predicted_rps(data, size, data[0], data[1]);
    return 0;
}