#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_include)
# if __has_include(<gpac/avparse.h>)
#  include <gpac/avparse.h>
# endif
# if __has_include(<gpac/internal/media_dev.h>)
#  include <gpac/internal/media_dev.h>
# endif
# if __has_include(<gpac/bitstream.h>)
#  include <gpac/bitstream.h>
# endif
#endif

#define RBSP_CAP 2048
#define NAL_CAP  3072

typedef struct {
    uint8_t bytes[RBSP_CAP];
    size_t bits;
    int overflow;
} BitWriter;

static void put_bit(BitWriter *w, unsigned bit)
{
    if (w->bits >= RBSP_CAP * 8) {
        w->overflow = 1;
        return;
    }
    if (bit & 1)
        w->bytes[w->bits / 8] |= (uint8_t)(0x80u >> (w->bits % 8));
    w->bits++;
}

static void put_bits(BitWriter *w, uint32_t value, unsigned count)
{
    while (count)
        put_bit(w, (value >> --count) & 1u);
}

static void put_ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0;
    uint32_t tmp = code;

    while (tmp) {
        width++;
        tmp >>= 1;
    }
    while (width > 1) {
        put_bit(w, 0);
        width--;
    }
    put_bits(w, code, 32u - (unsigned)__builtin_clz(code));
}

static void put_ptl(BitWriter *w)
{
    put_bits(w, 0, 2);          /* general_profile_space */
    put_bit(w, 0);              /* general_tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000u, 32);
    put_bit(w, 1);              /* progressive_source_flag */
    put_bit(w, 0);              /* interlaced_source_flag */
    put_bit(w, 0);              /* non_packed_constraint_flag */
    put_bit(w, 1);              /* frame_only_constraint_flag */
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);         /* reserved constraint bits */
    put_bits(w, 120, 8);        /* general_level_idc */
}

static size_t finish_nal(BitWriter *w, uint8_t type, uint8_t *nal)
{
    size_t i, count, out = 2;
    unsigned zeros = 0;

    put_bit(w, 1);
    while (w->bits & 7)
        put_bit(w, 0);
    if (w->overflow)
        return 0;

    nal[0] = (uint8_t)(type << 1);
    nal[1] = 1;                 /* nuh_temporal_id_plus1 */
    count = w->bits / 8;

    for (i = 0; i < count; i++) {
        uint8_t b = w->bytes[i];
        if (zeros >= 2 && b <= 3) {
            if (out >= NAL_CAP)
                return 0;
            nal[out++] = 3;     /* emulation-prevention byte */
            zeros = 0;
        }
        if (out >= NAL_CAP)
            return 0;
        nal[out++] = b;
        zeros = b == 0 ? zeros + 1 : 0;
    }
    return out;
}

static size_t make_vps(uint8_t *nal)
{
    BitWriter w = {{0}, 0, 0};

    put_bits(&w, 0, 4);
    put_bit(&w, 1);             /* vps_base_layer_internal_flag */
    put_bit(&w, 1);             /* vps_base_layer_available_flag */
    put_bits(&w, 0, 6);         /* vps_max_layers_minus1 */
    put_bits(&w, 0, 3);         /* vps_max_sub_layers_minus1 */
    put_bit(&w, 1);             /* vps_temporal_id_nesting_flag */
    put_bits(&w, 0xffff, 16);
    put_ptl(&w);
    put_bit(&w, 0);             /* sub_layer_ordering_info_present */
    put_ue(&w, 15);             /* max_dec_pic_buffering_minus1 */
    put_ue(&w, 0);             /* max_num_reorder_pics */
    put_ue(&w, 0);             /* max_latency_increase_plus1 */
    put_bits(&w, 0, 6);         /* vps_max_layer_id */
    put_ue(&w, 0);             /* vps_num_layer_sets_minus1 */
    put_bit(&w, 0);             /* vps_timing_info_present_flag */
    put_bit(&w, 0);             /* vps_extension_flag */
    return finish_nal(&w, 32, nal);
}

static size_t make_sps(uint8_t *nal, unsigned negative, unsigned positive)
{
    BitWriter w = {{0}, 0, 0};
    unsigned i;

    put_bits(&w, 0, 4);        /* sps_video_parameter_set_id */
    put_bits(&w, 0, 3);        /* sps_max_sub_layers_minus1 */
    put_bit(&w, 1);            /* sps_temporal_id_nesting_flag */
    put_ptl(&w);
    put_ue(&w, 0);            /* sps_seq_parameter_set_id */
    put_ue(&w, 1);            /* chroma_format_idc */
    put_ue(&w, 64);           /* pic_width_in_luma_samples */
    put_ue(&w, 64);           /* pic_height_in_luma_samples */
    put_bit(&w, 0);            /* conformance_window_flag */
    put_ue(&w, 0);            /* bit_depth_luma_minus8 */
    put_ue(&w, 0);            /* bit_depth_chroma_minus8 */
    put_ue(&w, 4);            /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bit(&w, 0);            /* sub_layer_ordering_info_present */
    put_ue(&w, 15);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);            /* log2_min_luma_coding_block_size_minus3 */
    put_ue(&w, 3);            /* log2_diff_max_min_luma_coding_block_size */
    put_ue(&w, 0);            /* log2_min_luma_transform_block_size_minus2 */
    put_ue(&w, 3);            /* log2_diff_max_min_luma_transform_block_size */
    put_ue(&w, 0);            /* max_transform_hierarchy_depth_inter */
    put_ue(&w, 0);            /* max_transform_hierarchy_depth_intra */
    put_bit(&w, 0);            /* scaling_list_enabled_flag */
    put_bit(&w, 0);            /* amp_enabled_flag */
    put_bit(&w, 0);            /* sample_adaptive_offset_enabled_flag */
    put_bit(&w, 0);            /* pcm_enabled_flag */

    put_ue(&w, 1);            /* one prior short-term RPS in the SPS */
    put_ue(&w, negative);
    put_ue(&w, positive);
    for (i = 0; i < negative; i++) {
        put_ue(&w, 0);        /* delta_poc_s0_minus1 */
        put_bit(&w, 1);        /* used_by_curr_pic_s0_flag */
    }
    for (i = 0; i < positive; i++) {
        put_ue(&w, 0);        /* delta_poc_s1_minus1 */
        put_bit(&w, 1);        /* used_by_curr_pic_s1_flag */
    }

    put_bit(&w, 0);            /* long_term_ref_pics_present_flag */
    put_bit(&w, 0);            /* sps_temporal_mvp_enabled_flag */
    put_bit(&w, 1);            /* strong_intra_smoothing_enabled_flag */
    put_bit(&w, 0);            /* vui_parameters_present_flag */
    put_bit(&w, 0);            /* sps_extension_present_flag */
    return finish_nal(&w, 33, nal);
}

static size_t make_pps(uint8_t *nal)
{
    BitWriter w = {{0}, 0, 0};

    put_ue(&w, 0);            /* pps_pic_parameter_set_id */
    put_ue(&w, 0);            /* pps_seq_parameter_set_id */
    put_bit(&w, 0);            /* dependent_slice_segments_enabled_flag */
    put_bit(&w, 0);            /* output_flag_present_flag */
    put_bits(&w, 0, 3);        /* num_extra_slice_header_bits */
    put_bit(&w, 0);            /* sign_data_hiding_enabled_flag */
    put_bit(&w, 0);            /* cabac_init_present_flag */
    put_ue(&w, 0);            /* num_ref_idx_l0_default_active_minus1 */
    put_ue(&w, 0);            /* num_ref_idx_l1_default_active_minus1 */
    put_ue(&w, 0);            /* init_qp_minus26, signed zero */
    put_bit(&w, 0);            /* constrained_intra_pred_flag */
    put_bit(&w, 0);            /* transform_skip_enabled_flag */
    put_bit(&w, 0);            /* cu_qp_delta_enabled_flag */
    put_ue(&w, 0);            /* pps_cb_qp_offset, signed zero */
    put_ue(&w, 0);            /* pps_cr_qp_offset, signed zero */
    put_bit(&w, 0);            /* pps_slice_chroma_qp_offsets_present_flag */
    put_bit(&w, 0);            /* weighted_pred_flag */
    put_bit(&w, 0);            /* weighted_bipred_flag */
    put_bit(&w, 0);            /* transquant_bypass_enabled_flag */
    put_bit(&w, 0);            /* tiles_enabled_flag */
    put_bit(&w, 0);            /* entropy_coding_sync_enabled_flag */
    put_bit(&w, 1);            /* pps_loop_filter_across_slices_enabled_flag */
    put_bit(&w, 0);            /* deblocking_filter_control_present_flag */
    put_bit(&w, 0);            /* pps_scaling_list_data_present_flag */
    put_bit(&w, 0);            /* lists_modification_present_flag */
    put_ue(&w, 0);            /* log2_parallel_merge_level_minus2 */
    put_bit(&w, 0);            /* slice_segment_header_extension_present_flag */
    put_bit(&w, 0);            /* pps_extension_present_flag */
    return finish_nal(&w, 34, nal);
}

static size_t make_b_slice(uint8_t *nal, const uint8_t *data,
                           size_t size, unsigned prior_count)
{
    BitWriter w = {{0}, 0, 0};
    unsigned j;

    put_bit(&w, 1);            /* first_slice_segment_in_pic_flag */
    put_ue(&w, 0);            /* slice_pic_parameter_set_id */
    put_ue(&w, 0);            /* slice_type: B */
    put_bits(&w, data[2], 8);  /* slice_pic_order_cnt_lsb */
    put_bit(&w, 0);            /* short_term_ref_pic_set_sps_flag */

    put_bit(&w, 1);            /* inter_ref_pic_set_prediction_flag */
    put_ue(&w, 0);            /* delta_idx_minus1 */
    put_bit(&w, 1);            /* negative delta_rps */
    put_ue(&w, data[3]);      /* abs_delta_rps_minus1: full byte range */

    for (j = 0; j <= prior_count; j++) {
        unsigned used = j == 0 ? 1 : (data[4 + (j % (size - 4))] & 1u);
        put_bit(&w, used);
        if (!used)
            put_bit(&w, 1);    /* use_delta_flag: retain predicted picture */
    }

    put_bit(&w, 0);            /* num_ref_idx_active_override_flag */
    put_bit(&w, 0);            /* mvd_l1_zero_flag */
    put_ue(&w, 0);            /* five_minus_max_num_merge_cand */
    put_ue(&w, 0);            /* slice_qp_delta, signed zero */
    put_bit(&w, 0);            /* loop_filter_across_slices_enabled_flag */
    return finish_nal(&w, 1, nal); /* TRAIL_R */
}

static s32 parse_nal(const uint8_t *nal, size_t length, HEVCState *state)
{
    GF_BitStream *bs;
    u8 type = 0, temporal = 0, layer = 0;
    s32 result;

    if (!length)
        return -1;
    bs = gf_bs_new(nal, length, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &type, &temporal, &layer);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_Err error;
    GF_FilterSession *session;
    GF_Filter *source, *inspect;
    HEVCState *state;
    uint8_t nal[NAL_CAP];
    size_t length;
    unsigned negative, positive;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact bytes-to-file mapping. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    session = gf_fs_new_defaults(0);
    if (session) {
        source = gf_fs_load_source(session, filename, NULL, NULL, &error);
        inspect = gf_fs_load_filter(session, "inspect:deep:analyze=bs", &error);
        (void)source;
        (void)inspect;
        gf_fs_run(session);
        gf_fs_del(session);
    }
    unlink(filename);

    if (size < 32 || size > (1u << 20))
        return 0;

    /*
     * XOR is bijective over all 256 byte values: neither RPS count is
     * clamped. The recorded seed starts with a 16-picture prior RPS.
     */
    negative = (unsigned)(data[0] ^ 0x78u);
    positive = (unsigned)(data[1] ^ 0x74u);

    state = (HEVCState *)calloc(1, sizeof(*state));
    if (!state)
        return 0;

    length = make_vps(nal);
    if (!length || parse_nal(nal, length, state) < 0)
        goto done;

    length = make_sps(nal, negative, positive);
    if (!length || parse_nal(nal, length, state) < 0)
        goto done;

    length = make_pps(nal);
    if (!length || parse_nal(nal, length, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    length = make_b_slice(nal, data, size, negative + positive);
    if (length)
        (void)parse_nal(nal, length, state);

done:
    free(state);
    return 0;
}