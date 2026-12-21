#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <gpac/avparse.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t rbsp[2048];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bit(NALWriter *w, unsigned bit)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->rbsp)) {
        w->overflow = 1;
        return;
    }
    if (bit)
        w->rbsp[byte] |= (uint8_t)(0x80u >> (w->bits & 7));
    w->bits++;
}

static void put_bits(NALWriter *w, uint64_t value, unsigned count)
{
    while (count--)
        put_bit(w, (unsigned)((value >> count) & 1));
}

static void put_ue(NALWriter *w, unsigned value)
{
    unsigned code = value + 1;
    unsigned width = 0;
    unsigned tmp = code;

    while (tmp) {
        width++;
        tmp >>= 1;
    }
    while (width > 1) {
        put_bit(w, 0);
        width--;
    }
    /* All values supplied by this harness fit in 16 bits. */
    tmp = code;
    width = 0;
    while (tmp) {
        width++;
        tmp >>= 1;
    }
    put_bits(w, code, width);
}

static void finish_rbsp(NALWriter *w)
{
    put_bit(w, 1);
    while (w->bits & 7)
        put_bit(w, 0);
}

static void start_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    /* forbidden_zero_bit=0, layer_id=0, temporal_id_plus1=1 */
    put_bits(w, (type << 1), 8);
    put_bits(w, 1, 8);
}

static void put_profile(NALWriter *w)
{
    put_bits(w, 0, 2);           /* profile_space */
    put_bit(w, 0);               /* tier */
    put_bits(w, 1, 5);           /* Main profile */
    put_bits(w, 0x60000000u, 32);
    put_bit(w, 1);               /* progressive_source */
    put_bit(w, 0);               /* interlaced_source */
    put_bit(w, 0);               /* non_packed_constraint */
    put_bit(w, 1);               /* frame_only_constraint */
    put_bits(w, 0, 44);
    put_bits(w, 120, 8);         /* level */
}

static void make_vps(NALWriter *w)
{
    start_nal(w, 32);
    put_bits(w, 0, 4);
    put_bit(w, 1);
    put_bit(w, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bit(w, 1);
    put_bits(w, 0xffff, 16);
    put_profile(w);
    put_bit(w, 1);               /* sub_layer_ordering_info_present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);           /* max_layer_id */
    put_ue(w, 0);                /* num_layer_sets_minus1 */
    put_bit(w, 0);               /* timing_info_present */
    put_bit(w, 0);               /* extension */
    finish_rbsp(w);
}

static void make_sps(NALWriter *w, unsigned negative, unsigned positive)
{
    unsigned i;

    start_nal(w, 33);
    put_bits(w, 0, 4);           /* vps_id */
    put_bits(w, 0, 3);           /* max_sub_layers_minus1 */
    put_bit(w, 1);
    put_profile(w);
    put_ue(w, 0);                /* sps_id */
    put_ue(w, 1);                /* chroma_format_idc */
    put_ue(w, 64);               /* width */
    put_ue(w, 64);               /* height */
    put_bit(w, 0);               /* conformance window */
    put_ue(w, 0);                /* luma bit depth minus 8 */
    put_ue(w, 0);                /* chroma bit depth minus 8 */
    put_ue(w, 4);                /* POC LSB width: 8 bits */
    put_bit(w, 1);               /* sub-layer ordering present */
    put_ue(w, 15);               /* max_dec_pic_buffering_minus1 */
    put_ue(w, 0);                /* max_num_reorder_pics */
    put_ue(w, 0);                /* max_latency_increase_plus1 */
    put_ue(w, 0);                /* min coding block size */
    put_ue(w, 3);                /* max coding block size */
    put_ue(w, 0);                /* min transform block size */
    put_ue(w, 3);                /* max transform block size */
    put_ue(w, 0);                /* transform hierarchy depth inter */
    put_ue(w, 0);                /* transform hierarchy depth intra */
    put_bit(w, 0);               /* scaling lists */
    put_bit(w, 0);               /* AMP */
    put_bit(w, 0);               /* SAO */
    put_bit(w, 0);               /* PCM */

    put_ue(w, 1);                /* one preceding short-term RPS */
    put_ue(w, negative);         /* explicit RPS: num_negative_pics */
    put_ue(w, positive);         /* explicit RPS: num_positive_pics */
    for (i = 0; i < negative + positive; i++) {
        put_ue(w, 0);            /* consecutive delta POCs */
        put_bit(w, 1);           /* used_by_curr_pic */
    }

    put_bit(w, 0);               /* long-term references */
    put_bit(w, 0);               /* temporal MVP */
    put_bit(w, 0);               /* strong intra smoothing */
    put_bit(w, 0);               /* VUI */
    put_bit(w, 0);               /* SPS extension */
    finish_rbsp(w);
}

static void make_pps(NALWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);                /* pps_id */
    put_ue(w, 0);                /* sps_id */
    put_bit(w, 0);               /* dependent slices */
    put_bit(w, 0);               /* output flag */
    put_bits(w, 0, 3);           /* extra slice-header bits */
    put_bit(w, 0);               /* sign-data hiding */
    put_bit(w, 0);               /* CABAC init */
    put_ue(w, 0);                /* default L0 active minus one */
    put_ue(w, 0);                /* default L1 active minus one */
    put_ue(w, 0);                /* init_qp_minus26: signed zero */
    put_bit(w, 0);               /* constrained intra prediction */
    put_bit(w, 0);               /* transform skip */
    put_bit(w, 0);               /* CU QP delta */
    put_ue(w, 0);                /* cb_qp_offset: signed zero */
    put_ue(w, 0);                /* cr_qp_offset: signed zero */
    put_bit(w, 0);               /* slice chroma QP offsets */
    put_bit(w, 0);               /* weighted prediction */
    put_bit(w, 0);               /* weighted biprediction */
    put_bit(w, 0);               /* transquant bypass */
    put_bit(w, 0);               /* tiles */
    put_bit(w, 0);               /* entropy coding sync */
    put_bit(w, 0);               /* loop filter across slices */
    put_bit(w, 0);               /* deblocking filter control */
    put_bit(w, 0);               /* PPS scaling lists */
    put_bit(w, 0);               /* reference-list modification */
    put_ue(w, 0);                /* parallel merge level minus two */
    put_bit(w, 0);               /* slice-header extension */
    put_bit(w, 0);               /* PPS extension */
    finish_rbsp(w);
}

static void make_idr(NALWriter *w)
{
    start_nal(w, 19);
    put_bit(w, 1);               /* first slice */
    put_bit(w, 0);               /* no_output_of_prior_pics */
    put_ue(w, 0);                /* pps_id */
    put_ue(w, 2);                /* I slice */
    put_ue(w, 0);                /* slice_qp_delta: signed zero */
    finish_rbsp(w);
}

static void make_predicted_b_slice(NALWriter *w, const uint8_t *data,
                                   size_t size, unsigned prior_pics)
{
    unsigned i;

    start_nal(w, 1);            /* TRAIL_R */
    put_bit(w, 1);              /* first slice */
    put_ue(w, 0);               /* pps_id */
    put_ue(w, 0);               /* B slice */
    put_bits(w, data[20], 8);   /* pic_order_cnt_lsb */

    put_bit(w, 0);              /* RPS is in this slice, not the SPS */
    put_bit(w, 1);              /* inter_ref_pic_set_prediction_flag */
    put_ue(w, 0);               /* delta_idx_minus1: use preceding RPS */
    put_bit(w, data[21] & 1);   /* delta_rps_sign */
    put_ue(w, data[19]);        /* full 0..255 abs_delta_rps_minus1 */

    for (i = 0; i <= prior_pics; i++) {
        unsigned used = (i == prior_pics) ||
                        !(data[(22 + i) % size] & 0x80);
        put_bit(w, used);       /* used_by_curr_pic_flag */
        if (!used)
            put_bit(w, data[(39 + i) % size] & 1);
                                /* use_delta_flag */
    }

    put_bit(w, 0);              /* num_ref_idx_active_override_flag */
    put_bit(w, 0);              /* mvd_l1_zero_flag */
    put_ue(w, 0);               /* five_minus_max_num_merge_cand */
    put_ue(w, 0);               /* slice_qp_delta: signed zero */
    finish_rbsp(w);
}

/* Convert RBSP to an escaped NAL before passing it to GPAC's bitstream API. */
static int parse_nal(NALWriter *w, HEVCState *hevc)
{
    uint8_t nal[3072];
    size_t i, length = 0;
    unsigned zeros = 0;
    GF_BitStream *bs;
    u8 type = 0, temporal = 0, layer = 0;
    s32 result;

    if (w->overflow || (w->bits & 7) || w->bits < 16)
        return -1;

    for (i = 0; i < w->bits / 8; i++) {
        uint8_t byte = w->rbsp[i];
        if (i >= 2 && zeros >= 2 && byte <= 3) {
            if (length == sizeof(nal))
                return -1;
            nal[length++] = 3;
            zeros = 0;
        }
        if (length == sizeof(nal))
            return -1;
        nal[length++] = byte;
        zeros = byte == 0 ? zeros + 1 : 0;
    }

    bs = gf_bs_new(nal, length, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal, &layer);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err error;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    FILE *fp;
    HEVCState *hevc;
    NALWriter *w;

    /* Preserve the reference target's byte-for-byte file-to-filter route. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        src = gf_fs_load_source(fs, filename, NULL, NULL, &error);
        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &error);
        (void)src;
        (void)insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 22)
        return 0;

    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    w = (NALWriter *)malloc(sizeof(*w));
    if (!hevc || !w) {
        free(w);
        free(hevc);
        return 0;
    }

    hevc->full_slice_header_parse = GF_TRUE;
    make_vps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_sps(w, 8, 8);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_pps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_idr(w);
    if (parse_nal(w, hevc) < 0)
        goto done;

    /* The slice predicts from the SPS's explicit RPS. Delta and prediction
       flags come from the input, including values that produce 17 pictures. */
    make_predicted_b_slice(w, data, size, 16);
    (void)parse_nal(w, hevc);

    /* Also vary both preceding RPS counts over their entire byte ranges.
       Keep the same parser state and reach the predicted B-slice branch again
       whenever GPAC accepts the replacement SPS. */
    make_sps(w, data[17], data[18]);
    if (parse_nal(w, hevc) >= 0) {
        make_predicted_b_slice(w, data, size,
                               (unsigned)data[17] + (unsigned)data[18]);
        (void)parse_nal(w, hevc);
    }

done:
    free(w);
    free(hevc);
    return 0;
}