#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[4096];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bit(NALWriter *w, unsigned value)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->bytes)) {
        w->overflow = 1;
        return;
    }
    if ((w->bits & 7) == 0)
        w->bytes[byte] = 0;
    w->bytes[byte] |= (uint8_t)((value & 1) << (7 - (w->bits & 7)));
    w->bits++;
}

static void put_bits(NALWriter *w, uint32_t value, unsigned count)
{
    while (count)
        put_bit(w, value >> --count);
}

static void put_ue(NALWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    uint32_t tmp = code;
    unsigned width = 0, i;
    do {
        width++;
        tmp >>= 1;
    } while (tmp);
    for (i = 1; i < width; i++)
        put_bit(w, 0);
    put_bits(w, code, width);
}

static void finish_rbsp(NALWriter *w)
{
    put_bit(w, 1);
    while (w->bits & 7)
        put_bit(w, 0);
}

static void begin_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, type, 6); /* forbidden_zero_bit, then nal_unit_type */
    put_bits(w, 0, 6);    /* nuh_layer_id */
    put_bits(w, 1, 3);    /* nuh_temporal_id_plus1 */
}

/* The leading zero bit above is implicit: type occupies bits 6 through 1. */
static void begin_hevc_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bit(w, 0);
    put_bits(w, type, 6);
    put_bits(w, 0, 6);
    put_bits(w, 1, 3);
}

static void put_ptl(NALWriter *w)
{
    put_bits(w, 0, 2);          /* general_profile_space */
    put_bit(w, 0);              /* general_tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000, 32);
    put_bit(w, 1);              /* progressive_source */
    put_bit(w, 0);              /* interlaced_source */
    put_bit(w, 0);              /* non_packed_constraint */
    put_bit(w, 1);              /* frame_only_constraint */
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);
    put_bits(w, 120, 8);        /* general_level_idc */
}

/* Convert the constructed RBSP to a NAL with emulation-prevention bytes. */
static size_t encoded_nal(const NALWriter *w, uint8_t *out, size_t capacity)
{
    size_t i, n = 0;
    unsigned zero_run = 0;
    if (w->overflow || (w->bits & 7))
        return 0;
    for (i = 0; i < w->bits / 8; i++) {
        uint8_t b = w->bytes[i];
        if (i >= 2 && zero_run >= 2 && b <= 3) {
            if (n == capacity)
                return 0;
            out[n++] = 3;
            zero_run = 0;
        }
        if (n == capacity)
            return 0;
        out[n++] = b;
        zero_run = b ? 0 : zero_run + 1;
    }
    return n;
}

static void parse_nal(const NALWriter *w, HEVCState *state)
{
    uint8_t encoded[6144];
    u8 type = 0, temporal_id = 0, layer_id = 0;
    size_t length = encoded_nal(w, encoded, sizeof(encoded));
    GF_BitStream *bs;
    if (!length)
        return;
    bs = gf_bs_new(encoded, length, GF_BITSTREAM_READ);
    if (!bs)
        return;
    gf_hevc_parse_nalu_bs(bs, state, &type, &temporal_id, &layer_id);
    gf_bs_del(bs);
}

static void build_vps(NALWriter *w)
{
    begin_hevc_nal(w, 32);
    put_bits(w, 0, 4);
    put_bit(w, 1);
    put_bit(w, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bit(w, 1);
    put_bits(w, 0xffff, 16);
    put_ptl(w);
    put_bit(w, 1);      /* sub_layer_ordering_info_present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);  /* vps_max_layer_id */
    put_ue(w, 0);       /* vps_num_layer_sets_minus1 */
    put_bit(w, 0);      /* vps_timing_info_present */
    put_bit(w, 0);      /* vps_extension_flag */
    finish_rbsp(w);
}

static void build_sps(NALWriter *w, unsigned positive)
{
    unsigned i;
    begin_hevc_nal(w, 33);
    put_bits(w, 0, 4);  /* vps id */
    put_bits(w, 0, 3);  /* max_sub_layers_minus1 */
    put_bit(w, 1);
    put_ptl(w);
    put_ue(w, 0);       /* sps id */
    put_ue(w, 1);       /* chroma_format_idc */
    put_ue(w, 64);
    put_ue(w, 64);
    put_bit(w, 0);      /* conformance_window_flag */
    put_ue(w, 0);       /* bit depths */
    put_ue(w, 0);
    put_ue(w, 4);       /* log2_max_pic_order_cnt_lsb_minus4 */
    put_bit(w, 1);      /* sub_layer_ordering_info_present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);       /* coding and transform block sizes */
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);      /* scaling_list_enabled */
    put_bit(w, 0);      /* amp_enabled */
    put_bit(w, 0);      /* sample_adaptive_offset_enabled */
    put_bit(w, 0);      /* pcm_enabled */

    put_ue(w, 1);       /* one prior, explicit short-term RPS */
    put_ue(w, 12);      /* num_negative_pics */
    put_ue(w, positive);/* num_positive_pics: full fuzz-byte range */
    for (i = 0; i < 12 + positive; i++) {
        put_ue(w, 0);   /* successive delta POCs */
        put_bit(w, 1);  /* used_by_curr_pic */
    }

    put_bit(w, 0);      /* long_term_ref_pics_present */
    put_bit(w, 0);      /* sps_temporal_mvp_enabled */
    put_bit(w, 0);      /* strong_intra_smoothing_enabled */
    put_bit(w, 0);      /* vui_parameters_present */
    put_bit(w, 0);      /* sps_extension_present */
    finish_rbsp(w);
}

static void build_pps(NALWriter *w)
{
    begin_hevc_nal(w, 34);
    put_ue(w, 0);       /* pps id */
    put_ue(w, 0);       /* sps id */
    put_bit(w, 0);      /* dependent_slice_segments_enabled */
    put_bit(w, 0);      /* output_flag_present */
    put_bits(w, 0, 3);  /* num_extra_slice_header_bits */
    put_bit(w, 0);      /* sign_data_hiding_enabled */
    put_bit(w, 0);      /* cabac_init_present */
    put_ue(w, 0);       /* default L0 references minus one */
    put_ue(w, 0);       /* default L1 references minus one */
    put_ue(w, 0);       /* init_qp_minus26, signed Exp-Golomb zero */
    put_bit(w, 0);      /* constrained_intra_pred */
    put_bit(w, 0);      /* transform_skip_enabled */
    put_bit(w, 0);      /* cu_qp_delta_enabled */
    put_ue(w, 0);       /* pps_cb_qp_offset */
    put_ue(w, 0);       /* pps_cr_qp_offset */
    put_bit(w, 0);      /* slice_chroma_qp_offsets_present */
    put_bit(w, 0);      /* weighted_pred */
    put_bit(w, 0);      /* weighted_bipred */
    put_bit(w, 0);      /* transquant_bypass_enabled */
    put_bit(w, 0);      /* tiles_enabled */
    put_bit(w, 0);      /* entropy_coding_sync_enabled */
    put_bit(w, 0);      /* loop_filter_across_slices_enabled */
    put_bit(w, 0);      /* deblocking_filter_control_present */
    put_bit(w, 0);      /* scaling_list_data_present */
    put_bit(w, 0);      /* lists_modification_present */
    put_ue(w, 0);       /* log2_parallel_merge_level_minus2 */
    put_bit(w, 0);      /* slice_segment_header_extension_present */
    put_bit(w, 0);      /* pps_extension_present */
    finish_rbsp(w);
}

static void build_b_slice(NALWriter *w, const uint8_t *data, size_t size,
                          unsigned positive)
{
    unsigned j, previous = 12 + positive;
    begin_hevc_nal(w, 1);  /* TRAIL_R: non-IRAP B slice */
    put_bit(w, 1);         /* first_slice_segment_in_pic */
    put_ue(w, 0);          /* pps id */
    put_ue(w, 0);          /* slice_type B */
    put_bits(w, 1, 8);     /* slice_pic_order_cnt_lsb */
    put_bit(w, 0);         /* RPS comes from this slice, not SPS index */

    put_bit(w, 1);         /* inter_ref_pic_set_prediction_flag */
    put_bit(w, data[0] & 1); /* delta_rps_sign */
    put_ue(w, data[3]);    /* abs_delta_rps_minus1: full fuzz-byte range */
    for (j = 0; j <= previous; j++) {
        unsigned used = j == 0 ? 1 :
            ((data[4 + ((j - 1) % (size - 4))] >> ((j - 1) & 7)) & 1);
        put_bit(w, used);
        if (!used)
            put_bit(w, 1); /* use_delta_flag: retain predicted picture */
    }

    put_bit(w, 0);         /* num_ref_idx_active_override_flag */
    put_bit(w, 0);         /* mvd_l1_zero_flag */
    put_ue(w, 0);          /* five_minus_max_num_merge_cand */
    put_ue(w, 0);          /* slice_qp_delta, signed Exp-Golomb zero */
    finish_rbsp(w);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    GF_Err e;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    FILE *fp;
    HEVCState *hevc;
    NALWriter *w;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's unmodified file-input mapping. */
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

    if (size < 8)
        return 0;
    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    w = (NALWriter *)malloc(sizeof(*w));
    if (!hevc || !w) {
        free(w);
        free(hevc);
        return 0;
    }

    hevc->full_slice_header_parse = GF_TRUE;
    build_vps(w);
    parse_nal(w, hevc);
    build_sps(w, data[2]);
    parse_nal(w, hevc);
    build_pps(w);
    parse_nal(w, hevc);
    build_b_slice(w, data, size, data[2]);
    parse_nal(w, hevc);

    free(w);
    free(hevc);
    return 0;
}