#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <gpac/bitstream.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[2048];
    size_t bits;
    int overflow;
} NalWriter;

static void put_bits(NalWriter *w, uint64_t value, unsigned int count)
{
    while (count) {
        unsigned int shift = --count;
        size_t byte_index = w->bits / 8;

        if (byte_index >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> shift) & 1)
            w->bytes[byte_index] |= (uint8_t)(0x80u >> (w->bits % 8));
        w->bits++;
    }
}

static void put_ue(NalWriter *w, uint32_t value)
{
    uint64_t code = (uint64_t)value + 1;
    uint64_t t = code;
    unsigned int leading = 0;

    while (t > 1) {
        leading++;
        t >>= 1;
    }
    put_bits(w, 0, leading);
    put_bits(w, code, leading + 1);
}

static void finish_nal(NalWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits % 8)
        put_bits(w, 0, 1);
}

static void start_nal(NalWriter *w, uint8_t type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, (uint8_t)(type << 1), 8);
    put_bits(w, 1, 8); /* nuh_layer_id = 0, nuh_temporal_id_plus1 = 1 */
}

static void put_profile_tier_level(NalWriter *w)
{
    put_bits(w, 0, 2);          /* general_profile_space */
    put_bits(w, 0, 1);          /* general_tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000u, 32);
    put_bits(w, 1, 1);          /* progressive_source_flag */
    put_bits(w, 0, 1);          /* interlaced_source_flag */
    put_bits(w, 0, 1);          /* non_packed_constraint_flag */
    put_bits(w, 1, 1);          /* frame_only_constraint_flag */
    put_bits(w, 0, 44);         /* reserved constraint bits */
    put_bits(w, 120, 8);        /* general_level_idc */
}

static void make_vps(NalWriter *w)
{
    start_nal(w, 32);
    put_bits(w, 0, 4);          /* vps_video_parameter_set_id */
    put_bits(w, 1, 1);          /* vps_base_layer_internal_flag */
    put_bits(w, 1, 1);          /* vps_base_layer_available_flag */
    put_bits(w, 0, 6);          /* vps_max_layers_minus1 */
    put_bits(w, 0, 3);          /* vps_max_sub_layers_minus1 */
    put_bits(w, 1, 1);          /* vps_temporal_id_nesting_flag */
    put_bits(w, 0xffff, 16);
    put_profile_tier_level(w);
    put_bits(w, 1, 1);          /* vps_sub_layer_ordering_info_present_flag */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);          /* vps_max_layer_id */
    put_ue(w, 0);               /* vps_num_layer_sets_minus1 */
    put_bits(w, 0, 1);          /* vps_timing_info_present_flag */
    put_bits(w, 0, 1);          /* vps_extension_flag */
    finish_nal(w);
}

static void make_sps(NalWriter *w)
{
    unsigned int i;

    start_nal(w, 33);
    put_bits(w, 0, 4);          /* sps_video_parameter_set_id */
    put_bits(w, 0, 3);          /* sps_max_sub_layers_minus1 */
    put_bits(w, 1, 1);          /* sps_temporal_id_nesting_flag */
    put_profile_tier_level(w);
    put_ue(w, 0);               /* sps_seq_parameter_set_id */
    put_ue(w, 1);               /* chroma_format_idc */
    put_ue(w, 64);              /* pic_width_in_luma_samples */
    put_ue(w, 64);              /* pic_height_in_luma_samples */
    put_bits(w, 0, 1);          /* conformance_window_flag */
    put_ue(w, 0);               /* bit_depth_luma_minus8 */
    put_ue(w, 0);               /* bit_depth_chroma_minus8 */
    put_ue(w, 0);               /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bits(w, 1, 1);          /* sps_sub_layer_ordering_info_present_flag */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);               /* log2_min_luma_coding_block_size_minus3 */
    put_ue(w, 3);               /* log2_diff_max_min_luma_coding_block_size */
    put_ue(w, 0);               /* log2_min_luma_transform_block_size_minus2 */
    put_ue(w, 3);               /* log2_diff_max_min_luma_transform_block_size */
    put_ue(w, 0);               /* max_transform_hierarchy_depth_inter */
    put_ue(w, 0);               /* max_transform_hierarchy_depth_intra */
    put_bits(w, 0, 1);          /* scaling_list_enabled_flag */
    put_bits(w, 0, 1);          /* amp_enabled_flag */
    put_bits(w, 0, 1);          /* sample_adaptive_offset_enabled_flag */
    put_bits(w, 0, 1);          /* pcm_enabled_flag */

    put_ue(w, 1);               /* num_short_term_ref_pic_sets */
    put_ue(w, 15);              /* prior RPS: num_negative_pics */
    put_ue(w, 1);               /* prior RPS: num_positive_pics */
    for (i = 0; i < 16; i++) {
        put_ue(w, 0);           /* delta_poc_s0/s1_minus1 */
        put_bits(w, 1, 1);      /* used_by_curr_pic_s0/s1_flag */
    }

    put_bits(w, 0, 1);          /* long_term_ref_pics_present_flag */
    put_bits(w, 0, 1);          /* sps_temporal_mvp_enabled_flag */
    put_bits(w, 1, 1);          /* strong_intra_smoothing_enabled_flag */
    put_bits(w, 0, 1);          /* vui_parameters_present_flag */
    put_bits(w, 0, 1);          /* sps_extension_present_flag */
    finish_nal(w);
}

static void make_pps(NalWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);               /* pps_pic_parameter_set_id */
    put_ue(w, 0);               /* pps_seq_parameter_set_id */
    put_bits(w, 0, 1);          /* dependent_slice_segments_enabled_flag */
    put_bits(w, 0, 1);          /* output_flag_present_flag */
    put_bits(w, 0, 3);          /* num_extra_slice_header_bits */
    put_bits(w, 0, 1);          /* sign_data_hiding_enabled_flag */
    put_bits(w, 0, 1);          /* cabac_init_present_flag */
    put_ue(w, 0);               /* num_ref_idx_l0_default_active_minus1 */
    put_ue(w, 0);               /* num_ref_idx_l1_default_active_minus1 */
    put_ue(w, 0);               /* init_qp_minus26, signed zero */
    put_bits(w, 0, 1);          /* constrained_intra_pred_flag */
    put_bits(w, 0, 1);          /* transform_skip_enabled_flag */
    put_bits(w, 0, 1);          /* cu_qp_delta_enabled_flag */
    put_ue(w, 0);               /* pps_cb_qp_offset, signed zero */
    put_ue(w, 0);               /* pps_cr_qp_offset, signed zero */
    put_bits(w, 0, 1);          /* pps_slice_chroma_qp_offsets_present_flag */
    put_bits(w, 0, 1);          /* weighted_pred_flag */
    put_bits(w, 0, 1);          /* weighted_bipred_flag */
    put_bits(w, 0, 1);          /* transquant_bypass_enabled_flag */
    put_bits(w, 0, 1);          /* tiles_enabled_flag */
    put_bits(w, 0, 1);          /* entropy_coding_sync_enabled_flag */
    put_bits(w, 1, 1);          /* pps_loop_filter_across_slices_enabled_flag */
    put_bits(w, 0, 1);          /* deblocking_filter_control_present_flag */
    put_bits(w, 0, 1);          /* pps_scaling_list_data_present_flag */
    put_bits(w, 0, 1);          /* lists_modification_present_flag */
    put_ue(w, 0);               /* log2_parallel_merge_level_minus2 */
    put_bits(w, 0, 1);          /* slice_segment_header_extension_present_flag */
    put_bits(w, 0, 1);          /* pps_extension_present_flag */
    finish_nal(w);
}

static void make_b_slice(NalWriter *w, const uint8_t *data)
{
    unsigned int i;

    start_nal(w, 1);            /* TRAIL_R */
    put_bits(w, 1, 1);          /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);               /* slice_pic_parameter_set_id */
    put_ue(w, 0);               /* slice_type: B */
    put_bits(w, data[12] & 15, 4);
    put_bits(w, 0, 1);          /* short_term_ref_pic_set_sps_flag */
    put_bits(w, 1, 1);          /* inter_ref_pic_set_prediction_flag */
    put_bits(w, data[4] & 1, 1); /* delta_rps_sign */
    put_ue(w, data[3]);         /* abs_delta_rps_minus1: full byte range */

    /* Predict from all 16 pictures in the SPS RPS, plus the new delta.
       The input controls both flags for each candidate. Retain the new
       delta so even an all-zero input has a usable reference picture. */
    for (i = 0; i < 17; i++) {
        unsigned int used =
            (data[6 + i / 8] >> (i % 8)) & 1;
        if (i == 16)
            used = 1;
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, (data[9 + i / 8] >> (i % 8)) & 1, 1);
    }

    put_bits(w, 0, 1);          /* num_ref_idx_active_override_flag */
    put_bits(w, 0, 1);          /* mvd_l1_zero_flag */
    put_ue(w, 0);               /* five_minus_max_num_merge_cand */
    put_ue(w, 0);               /* slice_qp_delta, signed zero */
    put_bits(w, 1, 1);          /* slice_loop_filter_across_slices_enabled_flag */
    finish_nal(w);
}

static int parse_nal(const NalWriter *w, HEVCState *hevc)
{
    uint8_t escaped[4096];
    size_t i, length = w->bits / 8, out = 0;
    unsigned int consecutive_zeros = 0;
    GF_BitStream *bs;
    uint8_t type = 0, temporal_id = 0, layer_id = 0;
    int result;

    if (w->overflow || length < 2)
        return -1;

    for (i = 0; i < length; i++) {
        uint8_t byte = w->bytes[i];
        if (i >= 2 && consecutive_zeros >= 2 && byte <= 3) {
            if (out >= sizeof(escaped))
                return -1;
            escaped[out++] = 3;
            consecutive_zeros = 0;
        }
        if (out >= sizeof(escaped))
            return -1;
        escaped[out++] = byte;
        consecutive_zeros = byte == 0 ? consecutive_zeros + 1 : 0;
    }

    bs = gf_bs_new(escaped, out, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err e;
    HEVCState *hevc;
    NalWriter w;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact bytes-to-file mapping first. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 13)
        return 0;

    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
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
    make_b_slice(&w, data);
    (void)parse_nal(&w, hevc);

done:
    free(hevc);
    return 0;
}