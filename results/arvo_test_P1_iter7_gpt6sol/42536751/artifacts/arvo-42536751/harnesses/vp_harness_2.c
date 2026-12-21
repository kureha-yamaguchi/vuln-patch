#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <gpac/bitstream.h>
#include <gpac/avparse.h>

typedef struct {
    uint8_t bytes[8192];
    size_t len;
    unsigned bit;
} NALWriter;

static uint8_t input_byte(const uint8_t *data, size_t size, size_t index)
{
    return size ? data[index % size] : 0;
}

static void write_bit(NALWriter *w, unsigned value)
{
    if (w->len >= sizeof(w->bytes)) return;
    if (!w->bit) w->bytes[w->len] = 0;
    w->bytes[w->len] |= (uint8_t)((value & 1U) << (7 - w->bit));
    if (++w->bit == 8) {
        w->bit = 0;
        w->len++;
    }
}

static void write_bits(NALWriter *w, uint64_t value, unsigned count)
{
    while (count) {
        count--;
        write_bit(w, (unsigned)(value >> count));
    }
}

static void write_ue(NALWriter *w, uint32_t value)
{
    uint64_t code = (uint64_t)value + 1;
    uint64_t tmp = code;
    unsigned leading = 0, i;

    while (tmp >>= 1) leading++;
    for (i = 0; i < leading; i++) write_bit(w, 0);
    write_bits(w, code, leading + 1);
}

static void write_se_zero(NALWriter *w)
{
    write_ue(w, 0);
}

static void start_nal(NALWriter *w, unsigned type)
{
    w->len = 2;
    w->bit = 0;
    w->bytes[0] = (uint8_t)(type << 1);
    w->bytes[1] = 1; /* nuh_layer_id=0, nuh_temporal_id_plus1=1 */
}

static void finish_nal(NALWriter *w, int slice)
{
    write_bit(w, 1); /* rbsp_stop_one_bit */
    while (w->bit) write_bit(w, 0);
    if (slice && w->len + 64 <= sizeof(w->bytes)) {
        memset(w->bytes + w->len, 0, 64);
        w->len += 64;
    }
}

static void write_profile_tier_level(NALWriter *w)
{
    write_bits(w, 0, 2);          /* general_profile_space */
    write_bit(w, 0);              /* general_tier_flag */
    write_bits(w, 1, 5);          /* Main profile */
    write_bits(w, 0x60000000, 32);
    write_bit(w, 1);              /* progressive_source */
    write_bit(w, 0);              /* interlaced_source */
    write_bit(w, 0);              /* non_packed_constraint */
    write_bit(w, 1);              /* frame_only_constraint */
    write_bits(w, 0, 44);
    write_bits(w, 120, 8);        /* general_level_idc */
}

static void make_vps(NALWriter *w)
{
    start_nal(w, 32);
    write_bits(w, 0, 4);
    write_bit(w, 1);
    write_bit(w, 1);
    write_bits(w, 0, 6);
    write_bits(w, 0, 3);
    write_bit(w, 1);
    write_bits(w, 0xffff, 16);
    write_profile_tier_level(w);
    write_bit(w, 1);
    write_ue(w, 15);
    write_ue(w, 0);
    write_ue(w, 0);
    write_bits(w, 0, 6);
    write_ue(w, 0);
    write_bit(w, 0); /* vps_timing_info_present_flag */
    write_bit(w, 0); /* vps_extension_flag */
    finish_nal(w, 0);
}

static void make_sps(NALWriter *w, const uint8_t *data, size_t size,
                     uint32_t negative, uint32_t positive)
{
    uint32_t i;

    start_nal(w, 33);
    write_bits(w, 0, 4); /* sps_video_parameter_set_id */
    write_bits(w, 0, 3); /* sps_max_sub_layers_minus1 */
    write_bit(w, 1);
    write_profile_tier_level(w);
    write_ue(w, 0);     /* sps_seq_parameter_set_id */
    write_ue(w, 1);     /* chroma_format_idc */
    write_ue(w, 64);    /* width */
    write_ue(w, 64);    /* height */
    write_bit(w, 0);    /* conformance_window_flag */
    write_ue(w, 0);     /* bit_depth_luma_minus8 */
    write_ue(w, 0);     /* bit_depth_chroma_minus8 */
    write_ue(w, 4);     /* log2_max_pic_order_cnt_lsb_minus4 */
    write_bit(w, 1);    /* sps_sub_layer_ordering_info_present_flag */
    write_ue(w, 15);
    write_ue(w, 0);
    write_ue(w, 0);
    write_ue(w, 0);     /* log2_min_luma_coding_block_size_minus3 */
    write_ue(w, 3);     /* log2_diff_max_min_luma_coding_block_size */
    write_ue(w, 0);     /* log2_min_luma_transform_block_size_minus2 */
    write_ue(w, 3);     /* log2_diff_max_min_luma_transform_block_size */
    write_ue(w, 0);     /* max_transform_hierarchy_depth_inter */
    write_ue(w, 0);     /* max_transform_hierarchy_depth_intra */
    write_bit(w, 0);    /* scaling_list_enabled_flag */
    write_bit(w, 0);    /* amp_enabled_flag */
    write_bit(w, 0);    /* sample_adaptive_offset_enabled_flag */
    write_bit(w, 0);    /* pcm_enabled_flag */

    write_ue(w, 1);     /* one SPS RPS, used as the prediction reference */
    write_ue(w, negative);
    write_ue(w, positive);
    for (i = 0; i < negative; i++) {
        write_ue(w, input_byte(data, size, 8 + i) & 3U);
        write_bit(w, input_byte(data, size, 16 + i) & 1U);
    }
    for (i = 0; i < positive; i++) {
        write_ue(w, input_byte(data, size, 24 + i) & 3U);
        write_bit(w, input_byte(data, size, 32 + i) & 1U);
    }

    write_bit(w, 0); /* long_term_ref_pics_present_flag */
    write_bit(w, 0); /* sps_temporal_mvp_enabled_flag */
    write_bit(w, 1); /* strong_intra_smoothing_enabled_flag */
    write_bit(w, 0); /* vui_parameters_present_flag */
    write_bit(w, 0); /* sps_extension_present_flag */
    finish_nal(w, 0);
}

static void make_pps(NALWriter *w)
{
    start_nal(w, 34);
    write_ue(w, 0);  /* pps_pic_parameter_set_id */
    write_ue(w, 0);  /* pps_seq_parameter_set_id */
    write_bit(w, 0); /* dependent_slice_segments_enabled_flag */
    write_bit(w, 0); /* output_flag_present_flag */
    write_bits(w, 0, 3); /* num_extra_slice_header_bits */
    write_bit(w, 0); /* sign_data_hiding_enabled_flag */
    write_bit(w, 0); /* cabac_init_present_flag */
    write_ue(w, 0);  /* num_ref_idx_l0_default_active_minus1 */
    write_ue(w, 0);  /* num_ref_idx_l1_default_active_minus1 */
    write_se_zero(w); /* init_qp_minus26 */
    write_bit(w, 0); /* constrained_intra_pred_flag */
    write_bit(w, 0); /* transform_skip_enabled_flag */
    write_bit(w, 0); /* cu_qp_delta_enabled_flag */
    write_se_zero(w); /* pps_cb_qp_offset */
    write_se_zero(w); /* pps_cr_qp_offset */
    write_bit(w, 0); /* pps_slice_chroma_qp_offsets_present_flag */
    write_bit(w, 0); /* weighted_pred_flag */
    write_bit(w, 0); /* weighted_bipred_flag */
    write_bit(w, 0); /* transquant_bypass_enabled_flag */
    write_bit(w, 0); /* tiles_enabled_flag */
    write_bit(w, 0); /* entropy_coding_sync_enabled_flag */
    write_bit(w, 0); /* pps_loop_filter_across_slices_enabled_flag */
    write_bit(w, 0); /* deblocking_filter_control_present_flag */
    write_bit(w, 0); /* pps_scaling_list_data_present_flag */
    write_bit(w, 0); /* lists_modification_present_flag */
    write_ue(w, 0);  /* log2_parallel_merge_level_minus2 */
    write_bit(w, 0); /* slice_segment_header_extension_present_flag */
    write_bit(w, 0); /* pps_extension_present_flag */
    finish_nal(w, 0);
}

static void make_b_slice(NALWriter *w, const uint8_t *data, size_t size,
                         uint32_t negative, uint32_t positive)
{
    uint32_t j, prior_count = negative + positive;

    start_nal(w, 1);  /* TRAIL_R */
    write_bit(w, 1); /* first_slice_segment_in_pic_flag */
    write_ue(w, 0);  /* slice_pic_parameter_set_id */
    write_ue(w, 0);  /* slice_type: B */
    write_bits(w, input_byte(data, size, 3), 8);
    write_bit(w, 0); /* short_term_ref_pic_set_sps_flag */
    write_bit(w, 1); /* inter_ref_pic_set_prediction_flag */
    write_ue(w, 0);  /* delta_idx_minus1 */
    write_bit(w, input_byte(data, size, 4) & 1U);
    write_ue(w, input_byte(data, size, 5)); /* abs_delta_rps_minus1 */

    for (j = 0; j <= prior_count; j++) {
        unsigned used = (j == prior_count) ||
                        (input_byte(data, size, 6 + j) & 1U);
        write_bit(w, used);
        if (!used)
            write_bit(w, (input_byte(data, size, 7 + j) >> 1) & 1U);
    }

    write_bit(w, 0); /* num_ref_idx_active_override_flag */
    write_bit(w, 0); /* mvd_l1_zero_flag */
    write_ue(w, 0);  /* five_minus_max_num_merge_cand */
    write_se_zero(w); /* slice_qp_delta */
    finish_nal(w, 1);
}

static s32 parse_nal(NALWriter *w, HEVCState *hevc)
{
    uint8_t ebsp[16384];
    size_t i, out = 0;
    unsigned zeros = 0;
    u8 type = 0, temporal = 0, layer = 0;
    GF_BitStream *bs;
    s32 result;

    for (i = 0; i < w->len; i++) {
        uint8_t byte = w->bytes[i];
        if (i >= 2 && zeros >= 2 && byte <= 3) {
            if (out >= sizeof(ebsp)) return -1;
            ebsp[out++] = 3;
            zeros = 0;
        }
        if (out >= sizeof(ebsp)) return -1;
        ebsp[out++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }

    bs = gf_bs_new(ebsp, out, GF_BITSTREAM_READ);
    if (!bs) return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal, &layer);
    gf_bs_del(bs);
    return result;
}

static void run_predicted_rps(const uint8_t *data, size_t size,
                              uint32_t negative, uint32_t positive)
{
    HEVCState *hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    NALWriter *w = (NALWriter *)malloc(sizeof(*w));

    if (!hevc || !w) {
        free(w);
        free(hevc);
        return;
    }

    hevc->full_slice_header_parse = GF_TRUE;

    make_vps(w);
    if (parse_nal(w, hevc) < 0) goto done;
    make_sps(w, data, size, negative, positive);
    if (parse_nal(w, hevc) < 0) goto done;
    make_pps(w);
    if (parse_nal(w, hevc) < 0) goto done;
    make_b_slice(w, data, size, negative, positive);
    (void)parse_nal(w, hevc);

done:
    free(w);
    free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err e;

    if (size > (1U << 20)) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact bytes-to-source mapping. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        (void)gf_fs_load_source(fs, filename, NULL, NULL, &e);
        (void)gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    /* A valid 16-picture predecessor permits prediction to produce 17. */
    run_predicted_rps(data, size, 16, 0);

    /* Also expose the full byte range for both predecessor RPS counts. */
    if (size >= 2 && (data[0] != 16 || data[1] != 0))
        run_predicted_rps(data, size, data[0], data[1]);

    return 0;
}