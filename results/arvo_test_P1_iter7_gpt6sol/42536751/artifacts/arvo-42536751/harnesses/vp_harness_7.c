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
    u8 bytes[2048];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bits(NALWriter *w, u32 value, unsigned count)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t byte = w->bits / 8;
        if (byte >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1U)
            w->bytes[byte] |= (u8)(1U << (7 - (w->bits & 7)));
        ++w->bits;
    }
}

static void put_ue(NALWriter *w, u32 value)
{
    u32 code = value + 1;
    unsigned width = 0, i;
    for (u32 v = code; v; v >>= 1)
        ++width;
    for (i = 1; i < width; ++i)
        put_bits(w, 0, 1);
    put_bits(w, code, width);
}

static void put_se(NALWriter *w, int value)
{
    put_ue(w, value <= 0 ? (u32)(-2 * value) : (u32)(2 * value - 1));
}

static void finish_rbsp(NALWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits & 7)
        put_bits(w, 0, 1);
}

static void begin_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    w->bytes[0] = (u8)(type << 1);
    w->bytes[1] = 1; /* nuh_layer_id = 0, nuh_temporal_id_plus1 = 1 */
    w->bits = 16;
}

static void profile_tier_level(NALWriter *w)
{
    put_bits(w, 0, 2);          /* general_profile_space */
    put_bits(w, 0, 1);          /* general_tier_flag */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000U, 32);
    put_bits(w, 0, 16);
    put_bits(w, 0, 32);         /* constraint flags */
    put_bits(w, 120, 8);        /* general_level_idc */
}

static void make_vps(NALWriter *w)
{
    begin_nal(w, 32);
    put_bits(w, 0, 4);
    put_bits(w, 1, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    put_bits(w, 0xffff, 16);
    profile_tier_level(w);
    put_bits(w, 1, 1);          /* sub-layer ordering info present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);          /* vps_max_layer_id */
    put_ue(w, 0);              /* vps_num_layer_sets_minus1 */
    put_bits(w, 0, 1);          /* no timing information */
    put_bits(w, 0, 1);          /* no extension */
    finish_rbsp(w);
}

static void make_sps(NALWriter *w, u32 prior_negative_pics)
{
    u32 i;

    begin_nal(w, 33);
    put_bits(w, 0, 4);          /* sps_video_parameter_set_id */
    put_bits(w, 0, 3);          /* sps_max_sub_layers_minus1 */
    put_bits(w, 1, 1);
    profile_tier_level(w);
    put_ue(w, 0);              /* sps_seq_parameter_set_id */
    put_ue(w, 1);              /* 4:2:0 */
    put_ue(w, 64);             /* width */
    put_ue(w, 64);             /* height */
    put_bits(w, 0, 1);          /* no conformance window */
    put_ue(w, 0);              /* luma bit depth minus 8 */
    put_ue(w, 0);              /* chroma bit depth minus 8 */
    put_ue(w, 4);              /* POC LSB uses eight bits */
    put_bits(w, 1, 1);          /* sub-layer ordering info present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);              /* minimum coding block size */
    put_ue(w, 3);              /* maximum coding block size */
    put_ue(w, 0);              /* minimum transform block size */
    put_ue(w, 3);              /* maximum transform block size */
    put_ue(w, 0);              /* inter transform hierarchy depth */
    put_ue(w, 0);              /* intra transform hierarchy depth */
    put_bits(w, 0, 1);          /* no scaling list */
    put_bits(w, 0, 1);          /* AMP disabled */
    put_bits(w, 0, 1);          /* SAO disabled */
    put_bits(w, 0, 1);          /* PCM disabled */

    put_ue(w, 1);              /* one SPS short-term RPS */
    put_ue(w, prior_negative_pics);
    put_ue(w, 0);
    for (i = 0; i < prior_negative_pics; ++i) {
        put_ue(w, 0);          /* successive negative POC deltas */
        put_bits(w, 1, 1);     /* used by current picture */
    }

    put_bits(w, 0, 1);          /* no long-term references */
    put_bits(w, 0, 1);          /* temporal MVP disabled */
    put_bits(w, 1, 1);          /* strong intra smoothing */
    put_bits(w, 0, 1);          /* no VUI */
    put_bits(w, 0, 1);          /* no SPS extension */
    finish_rbsp(w);
}

static void make_pps(NALWriter *w)
{
    begin_nal(w, 34);
    put_ue(w, 0);              /* PPS ID */
    put_ue(w, 0);              /* SPS ID */
    put_bits(w, 0, 1);          /* no dependent slice segments */
    put_bits(w, 0, 1);          /* output flag absent */
    put_bits(w, 0, 3);          /* no extra slice-header bits */
    put_bits(w, 0, 1);          /* sign data hiding disabled */
    put_bits(w, 0, 1);          /* CABAC init absent */
    put_ue(w, 0);              /* one default L0 reference */
    put_ue(w, 0);              /* one default L1 reference */
    put_se(w, 0);              /* initial QP */
    put_bits(w, 0, 1);          /* constrained intra prediction */
    put_bits(w, 0, 1);          /* transform skip */
    put_bits(w, 0, 1);          /* CU QP delta */
    put_se(w, 0);
    put_se(w, 0);
    put_bits(w, 0, 1);          /* slice chroma QP offsets absent */
    put_bits(w, 0, 1);          /* weighted prediction disabled */
    put_bits(w, 0, 1);          /* weighted biprediction disabled */
    put_bits(w, 0, 1);          /* transquant bypass disabled */
    put_bits(w, 0, 1);          /* no tiles */
    put_bits(w, 0, 1);          /* no entropy coding sync */
    put_bits(w, 1, 1);          /* loop filter across slices */
    put_bits(w, 0, 1);          /* no deblocking control syntax */
    put_bits(w, 0, 1);          /* no PPS scaling list */
    put_bits(w, 0, 1);          /* no reference-list modification */
    put_ue(w, 0);              /* parallel merge level */
    put_bits(w, 0, 1);          /* no slice-header extension */
    put_bits(w, 0, 1);          /* no PPS extension */
    finish_rbsp(w);
}

static void make_predicted_b_slice(NALWriter *w, const u8 *data,
                                   size_t size, u32 prior_negative_pics)
{
    u32 j;

    begin_nal(w, 1);           /* TRAIL_R */
    put_bits(w, 1, 1);          /* first slice in picture */
    put_ue(w, 0);              /* PPS ID */
    put_ue(w, 0);              /* B slice */
    put_bits(w, data[7], 8);   /* slice_pic_order_cnt_lsb */
    put_bits(w, 0, 1);          /* RPS is specified in this slice */

    put_bits(w, 1, 1);          /* inter_ref_pic_set_prediction_flag */
    put_ue(w, data[6] & 1U);   /* delta_idx_minus1 */
    put_bits(w, !(data[4] & 1U), 1); /* delta_rps_sign */
    put_ue(w, data[5]);        /* full fuzzed delta magnitude */

    /*
     * The preceding SPS RPS has prior_negative_pics delta POCs.
     * Prediction reads prior_negative_pics + 1 flags, including the
     * additional zero-delta candidate. Keeping every flag set can
     * produce 17 predicted pictures from a valid 16-picture prior RPS.
     */
    for (j = 0; j <= prior_negative_pics; ++j) {
        u32 used = (data[3] & 1U)
            ? ((data[(8 + j / 8) % size] >> (j & 7)) & 1U)
            : 1U;
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, (data[(12 + j / 8) % size] >> (j & 7)) & 1U, 1);
    }

    put_bits(w, 0, 1);          /* num_ref_idx_active_override_flag */
    put_bits(w, 0, 1);          /* mvd_l1_zero_flag */
    put_ue(w, 0);              /* five_minus_max_num_merge_cand */
    put_se(w, 0);              /* slice_qp_delta */
    put_bits(w, 1, 1);          /* loop filter across slices */
    finish_rbsp(w);
}

static s32 parse_nal(const NALWriter *w, HEVCState *hevc)
{
    u8 ebsp[3072];
    size_t raw_size, out = 2, i;
    unsigned zeroes = 0;
    u8 type = 0, temporal_id = 0, layer_id = 0;
    GF_BitStream *bs;
    s32 result;

    if (w->overflow || (w->bits & 7))
        return -1;

    raw_size = w->bits / 8;
    ebsp[0] = w->bytes[0];
    ebsp[1] = w->bytes[1];
    for (i = 2; i < raw_size; ++i) {
        u8 byte = w->bytes[i];
        if (zeroes >= 2 && byte <= 3) {
            if (out >= sizeof(ebsp))
                return -1;
            ebsp[out++] = 3;
            zeroes = 0;
        }
        if (out >= sizeof(ebsp))
            return -1;
        ebsp[out++] = byte;
        zeroes = byte ? 0 : zeroes + 1;
    }

    bs = gf_bs_new(ebsp, out, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;
    HEVCState *hevc;
    NALWriter w;
    u32 prior_negative_pics;
    static int initialized;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's exact PoC-to-source mapping. */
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

    if (size < 8)
        return 0;

    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    if (!hevc)
        return 0;

    /*
     * Keep the SPS's explicit RPS within 1..16 pictures. The fuzzed
     * inter-RPS syntax can then derive a count exceeding that capacity
     * without requiring an oversized explicit SPS RPS.
     */
    prior_negative_pics = 16U - ((data[2] ^ 4U) & 15U);

    make_vps(&w);
    (void)parse_nal(&w, hevc);

    make_sps(&w, prior_negative_pics);
    if (parse_nal(&w, hevc) >= 0) {
        make_pps(&w);
        if (parse_nal(&w, hevc) >= 0) {
            hevc->full_slice_header_parse = GF_TRUE;
            make_predicted_b_slice(&w, data, size, prior_negative_pics);
            (void)parse_nal(&w, hevc);
        }
    }

    free(hevc);
    return 0;
}