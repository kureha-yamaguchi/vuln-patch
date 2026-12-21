#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[2048];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bits(NALWriter *w, uint64_t value, unsigned count)
{
    unsigned i;

    for (i = count; i; --i) {
        size_t bit = w->bits++;
        if (bit >= sizeof(w->bytes) * 8) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1)
            w->bytes[bit / 8] |= (uint8_t)(0x80u >> (bit % 8));
    }
}

static void put_ue(NALWriter *w, uint32_t value)
{
    uint64_t code = (uint64_t)value + 1;
    unsigned width = 0;
    uint64_t tmp = code;

    while (tmp) {
        ++width;
        tmp >>= 1;
    }
    put_bits(w, 0, width - 1);
    put_bits(w, code, width);
}

static void start_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, 0, 1);       /* forbidden_zero_bit */
    put_bits(w, type, 6);    /* nal_unit_type */
    put_bits(w, 0, 6);       /* nuh_layer_id */
    put_bits(w, 1, 3);       /* nuh_temporal_id_plus1 */
}

static void finish_nal(NALWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits % 8)
        put_bits(w, 0, 1);
}

static void put_profile_tier_level(NALWriter *w)
{
    put_bits(w, 0, 2);       /* profile_space */
    put_bits(w, 0, 1);       /* tier_flag */
    put_bits(w, 1, 5);       /* Main profile */
    put_bits(w, 0, 32);      /* compatibility flags */
    put_bits(w, 1, 1);       /* progressive_source_flag */
    put_bits(w, 0, 1);       /* interlaced_source_flag */
    put_bits(w, 0, 1);       /* non_packed_constraint_flag */
    put_bits(w, 1, 1);       /* frame_only_constraint_flag */
    put_bits(w, 0, 44);
    put_bits(w, 120, 8);     /* level_idc */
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
    put_bits(w, 0, 1);       /* sub_layer_ordering_info_present_flag */
    put_ue(w, 4);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);       /* vps_max_layer_id */
    put_ue(w, 0);            /* vps_num_layer_sets_minus1 */
    put_bits(w, 0, 1);       /* timing_info_present_flag */
    put_bits(w, 0, 1);       /* extension_flag */
    finish_nal(w);
}

static void make_sps(NALWriter *w)
{
    unsigned i;

    start_nal(w, 33);
    put_bits(w, 0, 4);       /* vps_id */
    put_bits(w, 0, 3);       /* max_sub_layers_minus1 */
    put_bits(w, 1, 1);       /* temporal_id_nesting_flag */
    put_profile_tier_level(w);
    put_ue(w, 0);            /* sps_id */
    put_ue(w, 1);            /* chroma_format_idc */
    put_ue(w, 64);           /* width */
    put_ue(w, 64);           /* height */
    put_bits(w, 0, 1);       /* conformance_window_flag */
    put_ue(w, 0);            /* bit_depth_luma_minus8 */
    put_ue(w, 0);            /* bit_depth_chroma_minus8 */
    put_ue(w, 4);            /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bits(w, 0, 1);       /* sub_layer_ordering_info_present_flag */
    put_ue(w, 4);            /* max_dec_pic_buffering_minus1 */
    put_ue(w, 0);            /* max_num_reorder_pics */
    put_ue(w, 0);            /* max_latency_increase_plus1 */
    put_ue(w, 0);            /* log2_min_luma_coding_block_size_minus3 */
    put_ue(w, 3);            /* log2_diff_max_min_luma_coding_block_size */
    put_ue(w, 0);            /* log2_min_luma_transform_block_size_minus2 */
    put_ue(w, 3);            /* log2_diff_max_min_luma_transform_block_size */
    put_ue(w, 0);            /* max_transform_hierarchy_depth_inter */
    put_ue(w, 0);            /* max_transform_hierarchy_depth_intra */
    put_bits(w, 0, 1);       /* scaling_list_enabled_flag */
    put_bits(w, 0, 1);       /* amp_enabled_flag */
    put_bits(w, 0, 1);       /* sample_adaptive_offset_enabled_flag */
    put_bits(w, 0, 1);       /* pcm_enabled_flag */

    put_ue(w, 1);            /* one prior short-term RPS */
    put_ue(w, 16);           /* num_negative_pics */
    put_ue(w, 0);            /* num_positive_pics */
    for (i = 0; i < 16; ++i) {
        put_ue(w, 0);        /* successive delta_poc_s0_minus1 */
        put_bits(w, 1, 1);   /* used_by_curr_pic_s0_flag */
    }

    put_bits(w, 0, 1);       /* long_term_ref_pics_present_flag */
    put_bits(w, 0, 1);       /* sps_temporal_mvp_enabled_flag */
    put_bits(w, 0, 1);       /* strong_intra_smoothing_enabled_flag */
    put_bits(w, 0, 1);       /* vui_parameters_present_flag */
    put_bits(w, 0, 1);       /* sps_extension_present_flag */
    finish_nal(w);
}

static void make_pps(NALWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);            /* pps_id */
    put_ue(w, 0);            /* sps_id */
    put_bits(w, 0, 1);       /* dependent_slice_segments_enabled_flag */
    put_bits(w, 0, 1);       /* output_flag_present_flag */
    put_bits(w, 0, 3);       /* num_extra_slice_header_bits */
    put_bits(w, 0, 1);       /* sign_data_hiding_enabled_flag */
    put_bits(w, 0, 1);       /* cabac_init_present_flag */
    put_ue(w, 0);            /* num_ref_idx_l0_default_active_minus1 */
    put_ue(w, 0);            /* num_ref_idx_l1_default_active_minus1 */
    put_ue(w, 0);            /* init_qp_minus26: signed zero */
    put_bits(w, 0, 1);       /* constrained_intra_pred_flag */
    put_bits(w, 0, 1);       /* transform_skip_enabled_flag */
    put_bits(w, 0, 1);       /* cu_qp_delta_enabled_flag */
    put_ue(w, 0);            /* pps_cb_qp_offset: signed zero */
    put_ue(w, 0);            /* pps_cr_qp_offset: signed zero */
    put_bits(w, 0, 1);       /* slice_chroma_qp_offsets_present_flag */
    put_bits(w, 0, 1);       /* weighted_pred_flag */
    put_bits(w, 0, 1);       /* weighted_bipred_flag */
    put_bits(w, 0, 1);       /* transquant_bypass_enabled_flag */
    put_bits(w, 0, 1);       /* tiles_enabled_flag */
    put_bits(w, 0, 1);       /* entropy_coding_sync_enabled_flag */
    put_bits(w, 0, 1);       /* loop_filter_across_slices_enabled_flag */
    put_bits(w, 0, 1);       /* deblocking_filter_control_present_flag */
    put_bits(w, 0, 1);       /* scaling_list_data_present_flag */
    put_bits(w, 0, 1);       /* lists_modification_present_flag */
    put_ue(w, 0);            /* log2_parallel_merge_level_minus2 */
    put_bits(w, 0, 1);       /* slice_segment_header_extension_present_flag */
    put_bits(w, 0, 1);       /* pps_extension_present_flag */
    finish_nal(w);
}

static void make_b_slice(NALWriter *w, const uint8_t *data, size_t size)
{
    unsigned i;

    start_nal(w, 1);         /* TRAIL_R */
    put_bits(w, 1, 1);       /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);            /* pps_id */
    put_ue(w, 0);            /* slice_type: B */
    put_bits(w, data[4], 8); /* slice_pic_order_cnt_lsb */
    put_bits(w, 0, 1);       /* short_term_ref_pic_set_sps_flag */
    put_bits(w, 1, 1);       /* inter_ref_pic_set_prediction_flag */
    put_bits(w, 1, 1);       /* delta_rps_sign */
    put_ue(w, data[3]);     /* full byte range of abs_delta_rps_minus1 */

    /* The prior RPS has 16 entries, so prediction reads 17 flag pairs.
       Retain every predicted delta while varying which pictures are used. */
    for (i = 0; i < 17; ++i) {
        unsigned used = i == 0 ? 1 :
                        (i == 16 ? 0 :
                         ((data[5 + (i % (size - 5))] >> (i & 7)) & 1));
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, 1, 1); /* use_delta_flag */
    }

    put_bits(w, 0, 1);       /* num_ref_idx_active_override_flag */
    put_bits(w, 0, 1);       /* mvd_l1_zero_flag */
    put_ue(w, 0);            /* five_minus_max_num_merge_cand */
    put_ue(w, 0);            /* slice_qp_delta: signed zero */
    finish_nal(w);
}

static int parse_nal(const NALWriter *w, HEVCState *hevc)
{
    uint8_t ebsp[4096];
    size_t length = w->bits / 8;
    size_t out = 0;
    size_t i;
    unsigned zeros = 0;
    GF_BitStream *bs;
    u8 type = 0, temporal = 0, layer = 0;
    s32 result;

    if (w->overflow || length < 2 || length + length / 2 + 2 > sizeof(ebsp))
        return -1;

    ebsp[out++] = w->bytes[0];
    ebsp[out++] = w->bytes[1];
    for (i = 2; i < length; ++i) {
        uint8_t byte = w->bytes[i];
        if (zeros >= 2 && byte <= 3) {
            ebsp[out++] = 3;
            zeros = 0;
        }
        ebsp[out++] = byte;
        zeros = byte == 0 ? zeros + 1 : 0;
    }

    bs = gf_bs_new(ebsp, out, GF_BITSTREAM_READ);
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
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    GF_Err e;
    HEVCState *hevc;
    NALWriter *w;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the recorded PoC's exact bytes-to-source mapping first. */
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

    if (size < 6)
        return 0;

    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    w = (NALWriter *)malloc(sizeof(*w));
    if (!hevc || !w) {
        free(w);
        free(hevc);
        return 0;
    }

    make_vps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_sps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_pps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;

    hevc->full_slice_header_parse = GF_TRUE;
    make_b_slice(w, data, size);
    (void)parse_nal(w, hevc);

done:
    free(w);
    free(hevc);
    return 0;
}