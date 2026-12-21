#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void gf_inspect_dump_nalu(FILE *dump, u8 *ptr, u32 ptr_size,
                                 Bool is_svc, HEVCState *hevc,
                                 AVCState *avc, VVCState *vvc,
                                 u32 nalh_size, Bool dump_crc,
                                 Bool is_encrypted);

typedef struct {
    u8 bytes[8192];
    size_t bits;
    int overflow;
} BitWriter;

static void put_bits(BitWriter *w, unsigned count, u32 value)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t byte = w->bits / 8;
        if (byte >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1U)
            w->bytes[byte] |= (u8)(0x80U >> (w->bits % 8));
        ++w->bits;
    }
}

static void put_ue(BitWriter *w, u32 value)
{
    u32 code = value + 1;
    unsigned width = 0;
    u32 tmp = code;
    while (tmp) {
        ++width;
        tmp >>= 1;
    }
    put_bits(w, width - 1, 0);
    put_bits(w, width, code);
}

static void finish_rbsp(BitWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits % 8)
        put_bits(w, 1, 0);
}

static void profile_tier_level(BitWriter *w)
{
    put_bits(w, 2, 0);   /* general_profile_space */
    put_bits(w, 1, 0);   /* general_tier_flag */
    put_bits(w, 5, 1);   /* Main profile */
    put_bits(w, 32, 0);  /* compatibility flags */
    put_bits(w, 4, 9);   /* progressive and frame-only */
    put_bits(w, 32, 0);
    put_bits(w, 12, 0);
    put_bits(w, 8, 120); /* general_level_idc */
}

static void write_rps(BitWriter *w, const u8 *data, size_t size,
                      u32 negative, u32 positive)
{
    u32 i;
    put_ue(w, negative);
    put_ue(w, positive);
    for (i = 0; i < negative + positive; ++i) {
        put_ue(w, data[(4 + i) % size]); /* delta_poc_*_minus1 */
        put_bits(w, 1, 1);               /* used_by_curr_pic */
    }
}

static size_t make_nal(u8 *out, size_t capacity, u8 type,
                       const BitWriter *w)
{
    size_t i, length = 2;
    unsigned zeros = 0;

    if (w->overflow || capacity < 2 || (w->bits % 8))
        return 0;

    out[0] = (u8)(type << 1);
    out[1] = 1; /* nuh_layer_id=0, nuh_temporal_id_plus1=1 */

    for (i = 0; i < w->bits / 8; ++i) {
        u8 byte = w->bytes[i];
        if (zeros >= 2 && byte <= 3) {
            if (length == capacity)
                return 0;
            out[length++] = 3; /* emulation-prevention byte */
            zeros = 0;
        }
        if (length == capacity)
            return 0;
        out[length++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }
    return length;
}

static void inspect_nal(FILE *dump, HEVCState *hevc, u8 *nal, size_t length)
{
    if (length)
        gf_inspect_dump_nalu(dump, nal, (u32)length, GF_FALSE,
                             hevc, NULL, NULL, 0, GF_FALSE, GF_FALSE);
}

static void inspect_generated_hevc(FILE *dump, const u8 *data, size_t size)
{
    BitWriter w;
    u8 nal[9216];
    size_t length;
    HEVCState *hevc;
    u32 negative, positive;
    int rps_in_sps;

    if (!dump || size < 4)
        return;

    negative = data[0];
    positive = data[1];
    rps_in_sps = data[3] & 1;
    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    if (!hevc)
        return;
    hevc->full_slice_header_parse = GF_TRUE;

    /* VPS */
    memset(&w, 0, sizeof(w));
    put_bits(&w, 4, 0);
    put_bits(&w, 1, 1);
    put_bits(&w, 1, 1);
    put_bits(&w, 6, 0);
    put_bits(&w, 3, 0);
    put_bits(&w, 1, 1);
    put_bits(&w, 16, 0xffff);
    profile_tier_level(&w);
    put_bits(&w, 1, 0);
    put_ue(&w, 4);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 6, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    finish_rbsp(&w);
    length = make_nal(nal, sizeof(nal), 32, &w);
    inspect_nal(dump, hevc, nal, length);

    /* SPS: mutations select either SPS-retained or slice-local RPS syntax. */
    memset(&w, 0, sizeof(w));
    put_bits(&w, 4, 0);
    put_bits(&w, 3, 0);
    put_bits(&w, 1, 1);
    profile_tier_level(&w);
    put_ue(&w, 0);  /* sps_seq_parameter_set_id */
    put_ue(&w, 1);  /* chroma_format_idc */
    put_ue(&w, 64);
    put_ue(&w, 64);
    put_bits(&w, 1, 0); /* conformance_window_flag */
    put_ue(&w, 0);     /* bit_depth_luma_minus8 */
    put_ue(&w, 0);     /* bit_depth_chroma_minus8 */
    put_ue(&w, 4);     /* 8-bit pic_order_cnt_lsb */
    put_bits(&w, 1, 0); /* sub-layer ordering info */
    put_ue(&w, 15);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 0); /* log2_min_luma_coding_block_size_minus3 */
    put_ue(&w, 3); /* log2_diff_max_min_luma_coding_block_size */
    put_ue(&w, 0);
    put_ue(&w, 3);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0); /* scaling_list_enabled_flag */
    put_bits(&w, 1, 0); /* amp_enabled_flag */
    put_bits(&w, 1, 0); /* sample_adaptive_offset_enabled_flag */
    put_bits(&w, 1, 0); /* pcm_enabled_flag */
    put_ue(&w, rps_in_sps ? 1 : 0);
    if (rps_in_sps)
        write_rps(&w, data, size, negative, positive);
    put_bits(&w, 1, 0); /* long_term_ref_pics_present_flag */
    put_bits(&w, 1, 0); /* sps_temporal_mvp_enabled_flag */
    put_bits(&w, 1, 1); /* strong_intra_smoothing_enabled_flag */
    put_bits(&w, 1, 0); /* vui_parameters_present_flag */
    put_bits(&w, 1, 0); /* sps_extension_present_flag */
    finish_rbsp(&w);
    length = make_nal(nal, sizeof(nal), 33, &w);
    inspect_nal(dump, hevc, nal, length);

    /* PPS with one default L0 and L1 reference. */
    memset(&w, 0, sizeof(w));
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0); /* dependent_slice_segments_enabled_flag */
    put_bits(&w, 1, 0); /* output_flag_present_flag */
    put_bits(&w, 3, 0); /* num_extra_slice_header_bits */
    put_bits(&w, 1, 0); /* sign_data_hiding_enabled_flag */
    put_bits(&w, 1, 0); /* cabac_init_present_flag */
    put_ue(&w, 0);     /* num_ref_idx_l0_default_active_minus1 */
    put_ue(&w, 0);     /* num_ref_idx_l1_default_active_minus1 */
    put_ue(&w, 0);     /* init_qp_minus26, signed zero */
    put_bits(&w, 1, 0); /* constrained_intra_pred_flag */
    put_bits(&w, 1, 0); /* transform_skip_enabled_flag */
    put_bits(&w, 1, 0); /* cu_qp_delta_enabled_flag */
    put_ue(&w, 0);     /* pps_cb_qp_offset, signed zero */
    put_ue(&w, 0);     /* pps_cr_qp_offset, signed zero */
    put_bits(&w, 1, 0); /* pps_slice_chroma_qp_offsets_present_flag */
    put_bits(&w, 1, 0); /* weighted_pred_flag */
    put_bits(&w, 1, 0); /* weighted_bipred_flag */
    put_bits(&w, 1, 0); /* transquant_bypass_enabled_flag */
    put_bits(&w, 1, 0); /* tiles_enabled_flag */
    put_bits(&w, 1, 0); /* entropy_coding_sync_enabled_flag */
    put_bits(&w, 1, 0); /* pps_loop_filter_across_slices_enabled_flag */
    put_bits(&w, 1, 0); /* deblocking_filter_control_present_flag */
    put_bits(&w, 1, 0); /* pps_scaling_list_data_present_flag */
    put_bits(&w, 1, 0); /* lists_modification_present_flag */
    put_ue(&w, 0);     /* log2_parallel_merge_level_minus2 */
    put_bits(&w, 1, 0); /* slice_segment_header_extension_present_flag */
    put_bits(&w, 1, 0); /* pps_extension_present_flag */
    finish_rbsp(&w);
    length = make_nal(nal, sizeof(nal), 34, &w);
    inspect_nal(dump, hevc, nal, length);

    if (negative || positive) {
        /* Non-IDR P/B slice: the full header consumes the fuzzed RPS counts. */
        memset(&w, 0, sizeof(w));
        put_bits(&w, 1, 1); /* first_slice_segment_in_pic_flag */
        put_ue(&w, 0);     /* slice_pic_parameter_set_id */
        put_ue(&w, (data[2] & 1) ? 0 : 1); /* B or P */
        put_bits(&w, 8, data[2]);         /* slice_pic_order_cnt_lsb */
        if (rps_in_sps) {
            put_bits(&w, 1, 1); /* short_term_ref_pic_set_sps_flag */
        } else {
            write_rps(&w, data, size, negative, positive);
        }
        put_bits(&w, 1, 0); /* num_ref_idx_active_override_flag */
        put_ue(&w, 0);      /* five_minus_max_num_merge_cand */
        put_ue(&w, 0);      /* slice_qp_delta, signed zero */
        finish_rbsp(&w);
        length = make_nal(nal, sizeof(nal), 1, &w); /* TRAIL_R */
        inspect_nal(dump, hevc, nal, length);
    }

    free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static FILE *dump;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    GF_Err e;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        dump = fopen("/dev/null", "wb");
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
        (void)src;

        /* Exercise direct public NAL inspection before the anchored run. */
        inspect_generated_hevc(dump, data, size);

        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        (void)insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    return 0;
}