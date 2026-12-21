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
    uint8_t bytes[4096];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bit(NALWriter *w, unsigned bit)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->bytes)) {
        w->overflow = 1;
        return;
    }
    if (bit & 1)
        w->bytes[byte] |= (uint8_t)(1u << (7 - (w->bits & 7)));
    w->bits++;
}

static void put_bits(NALWriter *w, uint64_t value, unsigned count)
{
    while (count)
        put_bit(w, (unsigned)((value >> --count) & 1));
}

static void put_ue(NALWriter *w, unsigned value)
{
    unsigned code = value + 1;
    unsigned leading = 0;
    unsigned tmp = code;
    while (tmp >>= 1)
        leading++;
    for (unsigned i = 0; i < leading; i++)
        put_bit(w, 0);
    put_bits(w, code, leading + 1);
}

static void begin_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, (type << 9) | 1, 16);
}

static void end_nal(NALWriter *w)
{
    put_bit(w, 1);
    while (w->bits & 7)
        put_bit(w, 0);
}

static void put_profile_tier_level(NALWriter *w)
{
    put_bits(w, 0, 2);          /* profile_space */
    put_bit(w, 0);              /* tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000u, 32);
    put_bits(w, 0, 48);         /* constraint flags */
    put_bits(w, 120, 8);        /* level_idc */
}

static int parse_nal(NALWriter *w, HEVCState *state)
{
    uint8_t escaped[8192];
    size_t in_len, out_len = 0;
    unsigned zeros = 0;
    GF_BitStream *bs;
    u8 type = 0, temporal_id = 0, layer_id = 0;
    s32 result;

    if (w->overflow)
        return -1;

    in_len = w->bits / 8;
    for (size_t i = 0; i < in_len; i++) {
        uint8_t byte = w->bytes[i];

        if (i >= 2 && zeros >= 2 && byte <= 3) {
            if (out_len >= sizeof(escaped))
                return -1;
            escaped[out_len++] = 3;
            zeros = 0;
        }
        if (out_len >= sizeof(escaped))
            return -1;
        escaped[out_len++] = byte;
        zeros = byte == 0 ? zeros + 1 : 0;
    }

    bs = gf_bs_new(escaped, out_len, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &type, &temporal_id,
                                   &layer_id);
    gf_bs_del(bs);
    return result;
}

static void make_vps(NALWriter *w)
{
    begin_nal(w, 32);
    put_bits(w, 0, 4);          /* vps_video_parameter_set_id */
    put_bit(w, 1);
    put_bit(w, 1);
    put_bits(w, 0, 6);          /* max_layers_minus1 */
    put_bits(w, 0, 3);          /* max_sub_layers_minus1 */
    put_bit(w, 1);
    put_bits(w, 0xffff, 16);
    put_profile_tier_level(w);
    put_bit(w, 0);              /* sub_layer_ordering_info_present */
    put_ue(w, 15);              /* max_dec_pic_buffering_minus1 */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);          /* max_layer_id */
    put_ue(w, 0);               /* num_layer_sets_minus1 */
    put_bit(w, 0);              /* timing_info_present */
    put_bit(w, 0);              /* extension_flag */
    end_nal(w);
}

static void make_sps(NALWriter *w, unsigned negative, unsigned positive)
{
    begin_nal(w, 33);
    put_bits(w, 0, 4);          /* vps id */
    put_bits(w, 0, 3);          /* max_sub_layers_minus1 */
    put_bit(w, 1);
    put_profile_tier_level(w);

    put_ue(w, 0);               /* sps id */
    put_ue(w, 1);               /* 4:2:0 */
    put_ue(w, 64);              /* width */
    put_ue(w, 64);              /* height */
    put_bit(w, 0);              /* conformance_window_flag */
    put_ue(w, 0);               /* bit_depth_luma_minus8 */
    put_ue(w, 0);               /* bit_depth_chroma_minus8 */
    put_ue(w, 4);               /* 8-bit picture order count */
    put_bit(w, 0);              /* sub_layer_ordering_info_present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);               /* min coding block size minus 3 */
    put_ue(w, 3);               /* max/min coding block size difference */
    put_ue(w, 0);               /* min transform block size minus 2 */
    put_ue(w, 3);               /* max/min transform block size difference */
    put_ue(w, 0);               /* inter transform hierarchy depth */
    put_ue(w, 0);               /* intra transform hierarchy depth */
    put_bit(w, 0);              /* scaling_list_enabled */
    put_bit(w, 1);              /* amp_enabled */
    put_bit(w, 0);              /* sample_adaptive_offset_enabled */
    put_bit(w, 0);              /* pcm_enabled */

    put_ue(w, 1);               /* one prior short-term RPS */
    put_ue(w, negative);        /* full fuzz-byte range, not clamped */
    put_ue(w, positive);        /* full fuzz-byte range, not clamped */
    for (unsigned i = 0; i < negative + positive; i++) {
        put_ue(w, 0);           /* delta_poc_minus1 */
        put_bit(w, 0);          /* not used by this SPS RPS */
    }

    put_bit(w, 0);              /* long_term_ref_pics_present */
    put_bit(w, 0);              /* temporal_mvp_enabled */
    put_bit(w, 1);              /* strong_intra_smoothing_enabled */
    put_bit(w, 0);              /* vui_parameters_present */
    put_bit(w, 0);              /* sps_extension_present */
    end_nal(w);
}

static void make_pps(NALWriter *w)
{
    begin_nal(w, 34);
    put_ue(w, 0);               /* pps id */
    put_ue(w, 0);               /* sps id */
    put_bit(w, 0);              /* dependent_slice_segments_enabled */
    put_bit(w, 0);              /* output_flag_present */
    put_bits(w, 0, 3);          /* extra slice header bits */
    put_bit(w, 0);              /* sign_data_hiding_enabled */
    put_bit(w, 0);              /* cabac_init_present */
    put_ue(w, 0);               /* default L0 references minus 1 */
    put_ue(w, 0);               /* default L1 references minus 1 */
    put_ue(w, 0);               /* init_qp_minus26: signed zero */
    put_bit(w, 0);              /* constrained_intra_pred */
    put_bit(w, 0);              /* transform_skip_enabled */
    put_bit(w, 0);              /* cu_qp_delta_enabled */
    put_ue(w, 0);               /* pps_cb_qp_offset: signed zero */
    put_ue(w, 0);               /* pps_cr_qp_offset: signed zero */
    put_bit(w, 0);              /* slice_chroma_qp_offsets_present */
    put_bit(w, 0);              /* weighted_pred */
    put_bit(w, 0);              /* weighted_bipred */
    put_bit(w, 0);              /* transquant_bypass_enabled */
    put_bit(w, 0);              /* tiles_enabled */
    put_bit(w, 0);              /* entropy_coding_sync_enabled */
    put_bit(w, 0);              /* loop_filter_across_slices_enabled */
    put_bit(w, 0);              /* deblocking_filter_control_present */
    put_bit(w, 0);              /* scaling_list_data_present */
    put_bit(w, 0);              /* lists_modification_present */
    put_ue(w, 0);               /* log2_parallel_merge_level_minus2 */
    put_bit(w, 0);              /* slice_header_extension_present */
    put_bit(w, 0);              /* pps_extension_present */
    end_nal(w);
}

static void make_b_slice(NALWriter *w, const uint8_t *data, size_t size,
                         unsigned prior_count)
{
    const uint8_t *flags = data + 24;
    size_t flag_size = size - 24;
    size_t payload_size = flag_size < 256 ? flag_size : 256;

    begin_nal(w, 1);            /* TRAIL_R */
    put_bit(w, 1);              /* first_slice_segment_in_pic */
    put_ue(w, 0);               /* pps id */
    put_ue(w, 0);               /* B slice */
    put_bits(w, 1, 8);          /* picture order count */
    put_bit(w, 0);              /* inline short-term RPS */
    put_bit(w, 1);              /* inter-RPS prediction */
    put_ue(w, 0);               /* delta_idx_minus1 */
    put_bit(w, data[23] & 1);   /* delta_rps_sign */
    put_ue(w, data[22]);        /* abs_delta_rps_minus1 */

    for (unsigned j = 0; j <= prior_count; j++) {
        unsigned used = j == 0 ? 1 :
            (flags[(j / 8) % flag_size] >> (7 - (j & 7))) & 1;
        put_bit(w, used);
        if (!used)
            put_bit(w, 1);      /* retain this predicted delta */
    }

    put_bit(w, 0);              /* num_ref_idx_active_override */
    put_bit(w, 0);              /* mvd_l1_zero */
    put_ue(w, 0);               /* five_minus_max_num_merge_cand */
    put_ue(w, 0);               /* slice_qp_delta: signed zero */

    for (size_t i = 0; i < payload_size; i++)
        put_bits(w, flags[i], 8);
    end_nal(w);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    HEVCState *state;
    NALWriter *w;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact file-to-source mapping first. */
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

    if (size < 25)
        return 0;

    state = (HEVCState *)calloc(1, sizeof(*state));
    w = (NALWriter *)malloc(sizeof(*w));
    if (!state || !w) {
        free(w);
        free(state);
        return 0;
    }

    make_vps(w);
    (void)parse_nal(w, state);

    make_sps(w, data[15], data[17]);
    if (parse_nal(w, state) < 0)
        goto done;

    make_pps(w);
    if (parse_nal(w, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    make_b_slice(w, data, size, (unsigned)data[15] + data[17]);
    (void)parse_nal(w, state);

done:
    free(w);
    free(state);
    return 0;
}