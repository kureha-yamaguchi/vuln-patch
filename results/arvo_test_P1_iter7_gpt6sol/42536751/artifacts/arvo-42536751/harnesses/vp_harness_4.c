#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[768];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bits(NALWriter *w, uint64_t value, unsigned count)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t byte = w->bits / 8;
        if (byte >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1)
            w->bytes[byte] |= (uint8_t)(0x80u >> (w->bits % 8));
        ++w->bits;
    }
}

static void put_ue(NALWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    uint32_t tmp = code;
    unsigned leading = 0;
    while (tmp >>= 1)
        ++leading;
    put_bits(w, 0, leading);
    put_bits(w, code, leading + 1);
}

static void put_se_zero(NALWriter *w)
{
    put_ue(w, 0);
}

static void start_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, 0, 1);       /* forbidden_zero_bit */
    put_bits(w, type, 6);
    put_bits(w, 0, 6);       /* nuh_layer_id */
    put_bits(w, 1, 3);       /* nuh_temporal_id_plus1 */
}

static void finish_nal(NALWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits & 7)
        put_bits(w, 0, 1);
}

static void put_profile_tier_level(NALWriter *w)
{
    put_bits(w, 0, 2);           /* general_profile_space */
    put_bits(w, 0, 1);           /* general_tier_flag */
    put_bits(w, 1, 5);           /* Main profile */
    put_bits(w, 0x40000000, 32); /* profile compatibility */
    put_bits(w, 0, 48);          /* constraint flags */
    put_bits(w, 120, 8);         /* general_level_idc */
}

static void make_vps(NALWriter *w)
{
    start_nal(w, 32);
    put_bits(w, 0, 4);
    put_bits(w, 1, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    put_bits(w, 0xffff, 16);
    put_profile_tier_level(w);
    put_bits(w, 1, 1); /* vps_sub_layer_ordering_info_present_flag */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6); /* vps_max_layer_id */
    put_ue(w, 0);      /* vps_num_layer_sets_minus1 */
    put_bits(w, 0, 1); /* vps_timing_info_present_flag */
    put_bits(w, 0, 1); /* vps_extension_flag */
    finish_nal(w);
}

static void make_sps(NALWriter *w)
{
    unsigned i;

    start_nal(w, 33);
    put_bits(w, 0, 4); /* sps_video_parameter_set_id */
    put_bits(w, 0, 3); /* sps_max_sub_layers_minus1 */
    put_bits(w, 1, 1);
    put_profile_tier_level(w);
    put_ue(w, 0);  /* sps_seq_parameter_set_id */
    put_ue(w, 1);  /* chroma_format_idc */
    put_ue(w, 64); /* pic_width_in_luma_samples */
    put_ue(w, 64); /* pic_height_in_luma_samples */
    put_bits(w, 0, 1); /* conformance_window_flag */
    put_ue(w, 0); /* bit_depth_luma_minus8 */
    put_ue(w, 0); /* bit_depth_chroma_minus8 */
    put_ue(w, 4); /* log2_max_pic_order_cnt_lsb_minus4 */

    put_bits(w, 1, 1); /* sps_sub_layer_ordering_info_present_flag */
    put_ue(w, 15);     /* sps_max_dec_pic_buffering_minus1 */
    put_ue(w, 0);
    put_ue(w, 0);

    put_ue(w, 0); /* log2_min_luma_coding_block_size_minus3 */
    put_ue(w, 3); /* log2_diff_max_min_luma_coding_block_size */
    put_ue(w, 0); /* log2_min_luma_transform_block_size_minus2 */
    put_ue(w, 3); /* log2_diff_max_min_luma_transform_block_size */
    put_ue(w, 0); /* max_transform_hierarchy_depth_inter */
    put_ue(w, 0); /* max_transform_hierarchy_depth_intra */
    put_bits(w, 0, 1); /* scaling_list_enabled_flag */
    put_bits(w, 0, 1); /* amp_enabled_flag */
    put_bits(w, 0, 1); /* sample_adaptive_offset_enabled_flag */
    put_bits(w, 0, 1); /* pcm_enabled_flag */

    put_ue(w, 1);  /* one SPS short-term RPS, preceding the slice RPS */
    put_ue(w, 15); /* num_negative_pics */
    put_ue(w, 1);  /* num_positive_pics */
    for (i = 0; i < 15; ++i) {
        put_ue(w, 0);      /* successive negative delta POCs */
        put_bits(w, 1, 1); /* used_by_curr_pic_s0_flag */
    }
    put_ue(w, 0);
    put_bits(w, 1, 1);

    put_bits(w, 0, 1); /* long_term_ref_pics_present_flag */
    put_bits(w, 0, 1); /* sps_temporal_mvp_enabled_flag */
    put_bits(w, 1, 1); /* strong_intra_smoothing_enabled_flag */
    put_bits(w, 0, 1); /* vui_parameters_present_flag */
    put_bits(w, 0, 1); /* sps_extension_present_flag */
    finish_nal(w);
}

static void make_pps(NALWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0); /* pps_pic_parameter_set_id */
    put_ue(w, 0); /* pps_seq_parameter_set_id */
    put_bits(w, 0, 1); /* dependent_slice_segments_enabled_flag */
    put_bits(w, 0, 1); /* output_flag_present_flag */
    put_bits(w, 0, 3); /* num_extra_slice_header_bits */
    put_bits(w, 0, 1); /* sign_data_hiding_enabled_flag */
    put_bits(w, 0, 1); /* cabac_init_present_flag */
    put_ue(w, 0); /* num_ref_idx_l0_default_active_minus1 */
    put_ue(w, 0); /* num_ref_idx_l1_default_active_minus1 */
    put_se_zero(w); /* init_qp_minus26 */
    put_bits(w, 0, 1); /* constrained_intra_pred_flag */
    put_bits(w, 0, 1); /* transform_skip_enabled_flag */
    put_bits(w, 0, 1); /* cu_qp_delta_enabled_flag */
    put_se_zero(w); /* pps_cb_qp_offset */
    put_se_zero(w); /* pps_cr_qp_offset */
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

static void make_b_slice(NALWriter *w, const uint8_t *data, size_t size)
{
    unsigned i;
    size_t suffix;

    start_nal(w, 1); /* TRAIL_R */
    put_bits(w, 1, 1); /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);      /* slice_pic_parameter_set_id */
    put_ue(w, 0);      /* slice_type: B */
    put_bits(w, 1, 8); /* slice_pic_order_cnt_lsb */
    put_bits(w, 0, 1); /* short_term_ref_pic_set_sps_flag */

    /* Inter-RPS prediction from the single RPS in the SPS. Keep the
       magnitude's entire eight-bit fuzz range, including large deltas. */
    put_bits(w, 1, 1);          /* inter_ref_pic_set_prediction_flag */
    put_bits(w, data[1] & 1, 1); /* delta_rps_sign */
    put_ue(w, data[0]);          /* abs_delta_rps_minus1 */

    /* NumDeltaPocs + 1 prediction flags: the extra candidate is the
       route to a reference count larger than the fixed-size RPS arrays. */
    for (i = 0; i < 17; ++i) {
        unsigned used = data[2 + i] != 0xfe;
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, data[2 + i] & 1, 1); /* use_delta_flag */
    }

    put_bits(w, 0, 1); /* num_ref_idx_active_override_flag */
    put_bits(w, 0, 1); /* mvd_l1_zero_flag */
    put_ue(w, 0);      /* five_minus_max_num_merge_cand */
    put_se_zero(w);    /* slice_qp_delta */

    suffix = size - 19;
    if (suffix > 128)
        suffix = 128;
    for (i = 0; i < suffix; ++i)
        put_bits(w, data[19 + i], 8);
    finish_nal(w);
}

static int parse_nal(NALWriter *w, HEVCState *hevc)
{
    uint8_t ebsp[1024];
    size_t input_size = (w->bits + 7) / 8;
    size_t length = 0;
    unsigned zeros = 0;
    size_t i;
    GF_BitStream *bs;
    u8 type = 0, temporal = 0, layer = 0;
    s32 result;

    if (w->overflow || input_size < 2)
        return -1;

    ebsp[length++] = w->bytes[0];
    ebsp[length++] = w->bytes[1];
    for (i = 2; i < input_size; ++i) {
        uint8_t byte = w->bytes[i];
        if (length + 2 > sizeof(ebsp))
            return -1;
        if (zeros >= 2 && byte <= 3) {
            ebsp[length++] = 3; /* emulation-prevention byte */
            zeros = 0;
        }
        ebsp[length++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }

    bs = gf_bs_new(ebsp, length, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal, &layer);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    HEVCState *hevc;
    NALWriter w;

    if (size > 262144)
        return 0;

    /* Preserve the recorded PoC's exact file-to-filter mapping first. */
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        (void)src;
        (void)insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 19)
        return 0;

    hevc = calloc(1, sizeof(*hevc));
    if (!hevc)
        return 0;

    make_vps(&w);
    if (parse_nal(&w, hevc) < 0)
        goto done;
    make_sps(&w);
    if (parse_nal(&w, hevc) < 0)
        goto done;
    make_pps(&w);
    if (parse_nal(&w, hevc) < 0)
        goto done;

    hevc->full_slice_header_parse = GF_TRUE;
    make_b_slice(&w, data, size);
    (void)parse_nal(&w, hevc);

done:
    free(hevc);
    return 0;
}