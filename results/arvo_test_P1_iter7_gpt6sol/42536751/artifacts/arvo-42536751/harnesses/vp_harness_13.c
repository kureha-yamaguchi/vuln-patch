#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    uint8_t bytes[4096];
    size_t bits;
    int overflow;
} BitWriter;

static void put_bit(BitWriter *w, unsigned bit)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->bytes)) {
        w->overflow = 1;
        return;
    }
    if (bit)
        w->bytes[byte] |= (uint8_t)(0x80u >> (w->bits % 8));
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
    uint32_t tmp = code;
    unsigned width = 0;
    unsigned i;

    do {
        width++;
        tmp >>= 1;
    } while (tmp);
    for (i = 1; i < width; i++)
        put_bit(w, 0);
    put_bits(w, code, width);
}

static void finish_rbsp(BitWriter *w)
{
    put_bit(w, 1);
    while (w->bits % 8)
        put_bit(w, 0);
}

static void start_nal(BitWriter *w, unsigned type)
{
    put_bits(w, 0, 1);     /* forbidden_zero_bit */
    put_bits(w, type, 6);
    put_bits(w, 0, 6);     /* nuh_layer_id */
    put_bits(w, 1, 3);     /* nuh_temporal_id_plus1 */
}

static void put_ptl(BitWriter *w)
{
    put_bits(w, 0, 2);             /* profile_space */
    put_bit(w, 0);                 /* tier_flag */
    put_bits(w, 1, 5);             /* Main profile */
    put_bits(w, 0x60000000u, 32); /* compatibility flags */
    put_bits(w, 0, 32);
    put_bits(w, 0, 16);            /* constraint flags */
    put_bits(w, 120, 8);           /* level_idc */
}

static uint8_t input_byte(const uint8_t *data, size_t size, size_t at)
{
    return at < size ? data[at] : 0;
}

/* Escape the generated RBSP, then use GPAC's real bitstream and NAL parser. */
static int parse_written(const BitWriter *w, HEVCState *state)
{
    uint8_t nal[8192];
    size_t in_size, out_size = 0, i;
    unsigned zeros = 0;
    GF_BitStream *bs;
    u8 type = 0, temporal_id = 0, layer_id = 0;
    s32 result;

    if (w->overflow || (w->bits % 8))
        return -1;

    in_size = w->bits / 8;
    for (i = 0; i < in_size; i++) {
        uint8_t b = w->bytes[i];
        if (i >= 2 && zeros >= 2 && b <= 3) {
            if (out_size >= sizeof(nal))
                return -1;
            nal[out_size++] = 3;
            zeros = 0;
        }
        if (out_size >= sizeof(nal))
            return -1;
        nal[out_size++] = b;
        zeros = b == 0 ? zeros + 1 : 0;
    }

    bs = gf_bs_new(nal, out_size, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &type, &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

static void build_vps(BitWriter *w)
{
    start_nal(w, 32);
    put_bits(w, 0, 4);     /* vps_video_parameter_set_id */
    put_bit(w, 1);         /* base_layer_internal */
    put_bit(w, 1);         /* base_layer_available */
    put_bits(w, 0, 6);     /* max_layers_minus1 */
    put_bits(w, 0, 3);     /* max_sub_layers_minus1 */
    put_bit(w, 1);         /* temporal_id_nesting */
    put_bits(w, 0xffff, 16);
    put_ptl(w);
    put_bit(w, 1);         /* sub_layer_ordering_info_present */
    put_ue(w, 4);          /* max_dec_pic_buffering_minus1 */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);     /* max_layer_id */
    put_ue(w, 0);          /* num_layer_sets_minus1 */
    put_bit(w, 0);         /* timing_info_present */
    put_bit(w, 0);         /* extension_flag */
    finish_rbsp(w);
}

static void build_sps(BitWriter *w, const uint8_t *data, size_t size,
                      unsigned negative, unsigned positive)
{
    unsigned i;
    start_nal(w, 33);
    put_bits(w, 0, 4);     /* vps_id */
    put_bits(w, 0, 3);     /* max_sub_layers_minus1 */
    put_bit(w, 1);         /* temporal_id_nesting */
    put_ptl(w);
    put_ue(w, 0);          /* sps_id */
    put_ue(w, 1);          /* chroma_format_idc */
    put_ue(w, 64);         /* width */
    put_ue(w, 64);         /* height */
    put_bit(w, 0);         /* conformance_window_flag */
    put_ue(w, 0);          /* bit_depth_luma_minus8 */
    put_ue(w, 0);          /* bit_depth_chroma_minus8 */
    put_ue(w, 4);          /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bit(w, 1);         /* sub_layer_ordering_info_present */
    put_ue(w, 4);          /* max_dec_pic_buffering_minus1 */
    put_ue(w, 0);          /* max_num_reorder_pics */
    put_ue(w, 0);          /* max_latency_increase_plus1 */
    put_ue(w, 0);          /* log2_min_luma_coding_block_size_minus3 */
    put_ue(w, 3);          /* log2_diff_max_min_luma_coding_block_size */
    put_ue(w, 0);          /* log2_min_luma_transform_block_size_minus2 */
    put_ue(w, 3);          /* log2_diff_max_min_luma_transform_block_size */
    put_ue(w, 0);          /* max_transform_hierarchy_depth_inter */
    put_ue(w, 0);          /* max_transform_hierarchy_depth_intra */
    put_bit(w, 0);         /* scaling_list_enabled */
    put_bit(w, 0);         /* amp_enabled */
    put_bit(w, 0);         /* sample_adaptive_offset_enabled */
    put_bit(w, 0);         /* pcm_enabled */

    put_ue(w, 1);          /* one prior short-term RPS */
    put_ue(w, negative);   /* explicit prior RPS: no clamping */
    put_ue(w, positive);
    for (i = 0; i < negative + positive; i++) {
        put_ue(w, 0);      /* delta_poc_s{0,1}_minus1 */
        put_bit(w, i == 0 || (input_byte(data, size, 32 + i) & 1u));
    }

    put_bit(w, 0);         /* long_term_ref_pics_present */
    put_bit(w, 0);         /* temporal_mvp_enabled */
    put_bit(w, 0);         /* strong_intra_smoothing_enabled */
    put_bit(w, 0);         /* vui_parameters_present */
    put_bit(w, 0);         /* sps_extension_present */
    finish_rbsp(w);
}

static void build_pps(BitWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);          /* pps_id */
    put_ue(w, 0);          /* sps_id */
    put_bit(w, 0);         /* dependent_slice_segments_enabled */
    put_bit(w, 0);         /* output_flag_present */
    put_bits(w, 0, 3);     /* num_extra_slice_header_bits */
    put_bit(w, 0);         /* sign_data_hiding_enabled */
    put_bit(w, 0);         /* cabac_init_present */
    put_ue(w, 0);          /* default L0 active minus one */
    put_ue(w, 0);          /* default L1 active minus one */
    put_ue(w, 0);          /* init_qp_minus26: signed zero */
    put_bit(w, 0);         /* constrained_intra_pred */
    put_bit(w, 0);         /* transform_skip_enabled */
    put_bit(w, 0);         /* cu_qp_delta_enabled */
    put_ue(w, 0);          /* pps_cb_qp_offset: signed zero */
    put_ue(w, 0);          /* pps_cr_qp_offset: signed zero */
    put_bit(w, 0);         /* slice_chroma_qp_offsets_present */
    put_bit(w, 0);         /* weighted_pred */
    put_bit(w, 0);         /* weighted_bipred */
    put_bit(w, 0);         /* transquant_bypass_enabled */
    put_bit(w, 0);         /* tiles_enabled */
    put_bit(w, 0);         /* entropy_coding_sync_enabled */
    put_bit(w, 0);         /* loop_filter_across_slices_enabled */
    put_bit(w, 0);         /* deblocking_filter_control_present */
    put_bit(w, 0);         /* scaling_list_data_present */
    put_bit(w, 0);         /* lists_modification_present */
    put_ue(w, 0);          /* log2_parallel_merge_level_minus2 */
    put_bit(w, 0);         /* slice_segment_header_extension_present */
    put_bit(w, 0);         /* pps_extension_present */
    finish_rbsp(w);
}

static void build_b_slice(BitWriter *w, const uint8_t *data, size_t size,
                          unsigned prior_pictures)
{
    unsigned j;
    start_nal(w, 1);      /* TRAIL_R */
    put_bit(w, 1);         /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);          /* pps_id */
    put_ue(w, 0);          /* slice_type: B */
    put_bits(w, input_byte(data, size, 17), 8); /* pic_order_cnt_lsb */
    put_bit(w, 0);         /* short_term_ref_pic_set_sps_flag */
    put_bit(w, 1);         /* inter_ref_pic_set_prediction_flag */
    put_ue(w, 0);          /* delta_idx_minus1 */
    put_bit(w, input_byte(data, size, 18) & 1u); /* delta_rps_sign */
    put_ue(w, input_byte(data, size, 19));       /* abs_delta_rps_minus1 */

    for (j = 0; j <= prior_pictures; j++) {
        unsigned used = j == 0 ||
            ((input_byte(data, size, 26 + j / 8) >> (7 - j % 8)) & 1u);
        put_bit(w, used);
        if (!used)
            put_bit(w, 1); /* use_delta_flag: retain predicted picture */
    }

    put_bit(w, 0);         /* num_ref_idx_active_override_flag */
    put_bit(w, 0);         /* mvd_l1_zero_flag */
    put_ue(w, 0);          /* five_minus_max_num_merge_cand */
    put_ue(w, 0);          /* slice_qp_delta: signed zero */
    finish_rbsp(w);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err error;
    HEVCState *state;
    BitWriter *w;
    unsigned negative, positive;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact bytes-to-source mapping. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &error);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &error);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 20 || size > 65536)
        return 0;

    /* These bytes remain full-range counts in the prior SPS RPS. */
    negative = data[13];
    positive = data[15];
    state = (HEVCState *)calloc(1, sizeof(*state));
    w = (BitWriter *)calloc(1, sizeof(*w));
    if (!state || !w)
        goto done;

    build_vps(w);
    if (parse_written(w, state) < 0)
        goto done;

    *w = (BitWriter){0};
    build_sps(w, data, size, negative, positive);
    if (parse_written(w, state) < 0)
        goto done;

    *w = (BitWriter){0};
    build_pps(w);
    if (parse_written(w, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    *w = (BitWriter){0};
    build_b_slice(w, data, size, negative + positive);
    (void)parse_written(w, state);

done:
    free(w);
    free(state);
    return 0;
}