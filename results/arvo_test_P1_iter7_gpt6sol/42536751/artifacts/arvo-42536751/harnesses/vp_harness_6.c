#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

typedef struct {
    uint8_t bytes[2048];
    size_t bits;
    int overflow;
} NalWriter;

static void put_bit(NalWriter *w, unsigned bit)
{
    if (w->bits >= sizeof(w->bytes) * 8) {
        w->overflow = 1;
        return;
    }
    if (bit & 1)
        w->bytes[w->bits / 8] |= (uint8_t)(0x80u >> (w->bits % 8));
    w->bits++;
}

static void put_bits(NalWriter *w, unsigned n, uint32_t value)
{
    while (n--)
        put_bit(w, (value >> n) & 1);
}

static void put_ue(NalWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;

    for (uint32_t v = code; v; v >>= 1)
        width++;
    for (i = 1; i < width; i++)
        put_bit(w, 0);
    put_bits(w, width, code);
}

static void finish_nal(NalWriter *w)
{
    put_bit(w, 1);
    while (w->bits % 8)
        put_bit(w, 0);
}

static void start_nal(NalWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bits(w, 8, type << 1);
    put_bits(w, 8, 1); /* layer_id = 0, temporal_id_plus1 = 1 */
}

static void put_profile_tier_level(NalWriter *w)
{
    put_bits(w, 2, 0);
    put_bit(w, 0);
    put_bits(w, 5, 1);           /* Main profile */
    put_bits(w, 32, 0x60000000);
    put_bit(w, 1);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 1);
    put_bits(w, 32, 0);
    put_bits(w, 12, 0);
    put_bits(w, 8, 120);
}

static void make_vps(NalWriter *w)
{
    start_nal(w, 32);
    put_bits(w, 4, 0);
    put_bit(w, 1);
    put_bit(w, 1);
    put_bits(w, 6, 0);
    put_bits(w, 3, 0);
    put_bit(w, 1);
    put_bits(w, 16, 0xffff);
    put_profile_tier_level(w);
    put_bit(w, 1);
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 6, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    finish_nal(w);
}

static void make_sps(NalWriter *w, unsigned negative, unsigned positive)
{
    unsigned i;

    start_nal(w, 33);
    put_bits(w, 4, 0);
    put_bits(w, 3, 0);
    put_bit(w, 1);
    put_profile_tier_level(w);
    put_ue(w, 0);
    put_ue(w, 1);
    put_ue(w, 64);
    put_ue(w, 64);
    put_bit(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 4);                /* eight POC-LSB bits */
    put_bit(w, 1);
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);               /* scaling lists */
    put_bit(w, 0);               /* AMP */
    put_bit(w, 0);               /* SAO */
    put_bit(w, 0);               /* PCM */

    put_ue(w, 1);                /* one prior short-term RPS */
    put_ue(w, negative);
    put_ue(w, positive);
    for (i = 0; i < negative + positive; i++) {
        put_ue(w, 0);
        put_bit(w, i == 0);
    }

    put_bit(w, 0);               /* long-term references */
    put_bit(w, 0);               /* temporal MVP */
    put_bit(w, 1);               /* strong intra smoothing */
    put_bit(w, 0);               /* VUI */
    put_bit(w, 0);               /* SPS extension */
    finish_nal(w);
}

static void make_pps(NalWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);               /* dependent slices */
    put_bit(w, 0);               /* output flag */
    put_bits(w, 3, 0);
    put_bit(w, 0);               /* sign data hiding */
    put_bit(w, 0);               /* CABAC init */
    put_ue(w, 0);                /* default L0 refs minus one */
    put_ue(w, 0);                /* default L1 refs minus one */
    put_ue(w, 0);                /* init QP delta: signed zero */
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);               /* CU QP delta */
    put_ue(w, 0);                /* Cb QP offset: signed zero */
    put_ue(w, 0);                /* Cr QP offset: signed zero */
    put_bit(w, 0);
    put_bit(w, 0);               /* weighted P prediction */
    put_bit(w, 0);               /* weighted B prediction */
    put_bit(w, 0);
    put_bit(w, 0);               /* tiles */
    put_bit(w, 0);               /* entropy coding sync */
    put_bit(w, 0);               /* cross-slice loop filtering */
    put_bit(w, 0);               /* deblocking controls */
    put_bit(w, 0);               /* PPS scaling lists */
    put_bit(w, 0);               /* reference-list modification */
    put_ue(w, 0);
    put_bit(w, 0);               /* slice-header extension */
    put_bit(w, 0);               /* PPS extension */
    finish_nal(w);
}

static unsigned input_bit(const uint8_t *data, size_t size,
                          size_t offset, unsigned index)
{
    return (data[(offset + index / 8) % size] >> (index % 8)) & 1;
}

static void make_b_slice(NalWriter *w, const uint8_t *data, size_t size,
                         unsigned prior_count, int fixed_prior)
{
    unsigned j;

    start_nal(w, 1);             /* TRAIL_R */
    put_bit(w, 1);               /* first slice in picture */
    put_ue(w, 0);                /* PPS ID */
    put_ue(w, 0);                /* B slice */
    put_bits(w, 8, 1);           /* POC LSB */
    put_bit(w, 0);               /* RPS is in the slice header */
    put_bit(w, 1);               /* inter-RPS prediction */
    put_ue(w, 0);                /* predict from the prior SPS RPS */
    put_bit(w, data[3] & 1);
    put_ue(w, (unsigned)data[2] + (fixed_prior ? 16u : 0u));

    for (j = 0; j <= prior_count; j++) {
        unsigned used = (j == prior_count) || input_bit(data, size, 4, j);
        put_bit(w, used);
        if (!used)
            put_bit(w, fixed_prior ? 1 : input_bit(data, size, 9, j));
    }

    put_bit(w, 0);               /* default reference counts */
    put_bit(w, 0);               /* mvd_l1_zero_flag */
    put_ue(w, 0);                /* five_minus_max_num_merge_cand */
    put_ue(w, 0);                /* slice_qp_delta: signed zero */
    finish_nal(w);
}

static int parse_nal(const NalWriter *w, HEVCState *hevc)
{
    uint8_t ebsp[4096];
    size_t i, length = (w->bits + 7) / 8, out = 0;
    unsigned zeros = 0;
    GF_BitStream *bs;
    u8 type = 0, temporal = 0, layer = 0;
    s32 result;

    if (w->overflow)
        return -1;

    for (i = 0; i < length; i++) {
        uint8_t byte = w->bytes[i];
        if (zeros >= 2 && byte <= 3) {
            if (out >= sizeof(ebsp))
                return -1;
            ebsp[out++] = 3;
            zeros = 0;
        }
        if (out >= sizeof(ebsp))
            return -1;
        ebsp[out++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }

    bs = gf_bs_new(ebsp, out, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, hevc, &type, &temporal, &layer);
    gf_bs_del(bs);
    return result;
}

static void exercise_predicted_rps(const uint8_t *data, size_t size,
                                   unsigned negative, unsigned positive,
                                   int fixed_prior)
{
    NalWriter *w;
    HEVCState *hevc;

    w = (NalWriter *)malloc(sizeof(*w));
    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    if (!w || !hevc)
        goto done;

    make_vps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_sps(w, negative, positive);
    if (parse_nal(w, hevc) < 0)
        goto done;
    make_pps(w);
    if (parse_nal(w, hevc) < 0)
        goto done;

    hevc->full_slice_header_parse = GF_TRUE;
    make_b_slice(w, data, size, negative + positive, fixed_prior);
    (void)parse_nal(w, hevc);

done:
    free(hevc);
    free(w);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    GF_Err e;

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
        src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        (void)src;
        (void)insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 4)
        return 0;

    /* A valid, maximal prior RPS gives prediction a seventeenth candidate. */
    exercise_predicted_rps(data, size, 16, 0, 1);

    /* Mutations also vary both explicitly encoded prior-picture counts. */
    if ((unsigned)data[0] + (unsigned)data[1] <= 32)
        exercise_predicted_rps(data, size, data[0], data[1], 0);

    return 0;
}