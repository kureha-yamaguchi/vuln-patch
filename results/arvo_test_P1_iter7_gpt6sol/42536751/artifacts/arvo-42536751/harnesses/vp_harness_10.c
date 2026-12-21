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
} BitWriter;

static void put_bits(BitWriter *w, uint32_t value, unsigned count)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t byte = w->bits / 8;
        if (byte >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1U)
            w->bytes[byte] |= (uint8_t)(0x80U >> (w->bits % 8));
        ++w->bits;
    }
}

static void put_ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (uint32_t v = code; v; v >>= 1)
        ++width;
    for (i = 1; i < width; ++i)
        put_bits(w, 0, 1);
    put_bits(w, code, width);
}

static void trailing_bits(BitWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits & 7)
        put_bits(w, 0, 1);
}

static void profile_tier_level(BitWriter *w)
{
    put_bits(w, 0, 2);             /* profile_space */
    put_bits(w, 0, 1);             /* tier_flag */
    put_bits(w, 1, 5);             /* Main profile */
    put_bits(w, 0x60000000U, 32); /* compatibility */
    put_bits(w, 1, 1);             /* progressive */
    put_bits(w, 0, 1);             /* interlaced */
    put_bits(w, 0, 1);             /* non_packed */
    put_bits(w, 1, 1);             /* frame_only */
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);
    put_bits(w, 120, 8);           /* level */
}

static void make_vps(BitWriter *w)
{
    put_bits(w, 0, 4);
    put_bits(w, 1, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    put_bits(w, 0xffff, 16);
    profile_tier_level(w);
    put_bits(w, 1, 1);
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    trailing_bits(w);
}

static void make_sps(BitWriter *w, const uint8_t *data, size_t size,
                     uint32_t negative, uint32_t positive)
{
    uint32_t j;

    put_bits(w, 0, 4);             /* VPS ID */
    put_bits(w, 0, 3);             /* one temporal layer */
    put_bits(w, 1, 1);
    profile_tier_level(w);
    put_ue(w, 0);                  /* SPS ID */
    put_ue(w, 1);                  /* 4:2:0 */
    put_ue(w, 64);
    put_ue(w, 64);
    put_bits(w, 0, 1);             /* conformance window */
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 4);                  /* eight POC-LSB bits */
    put_bits(w, 1, 1);             /* sub-layer ordering present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 1);             /* scaling lists */
    put_bits(w, 0, 1);             /* AMP */
    put_bits(w, 0, 1);             /* SAO */
    put_bits(w, 0, 1);             /* PCM */

    put_ue(w, 1);                  /* one prior short-term RPS */
    put_ue(w, negative);
    put_ue(w, positive);
    for (j = 0; j < negative + positive; ++j) {
        put_ue(w, 0);              /* successive POC deltas */
        put_bits(w, (data[(5 + j) % size] >> 2) & 1U, 1);
    }

    put_bits(w, 0, 1);             /* long-term references */
    put_bits(w, 0, 1);             /* temporal MVP */
    put_bits(w, 1, 1);             /* strong intra smoothing */
    put_bits(w, 0, 1);             /* VUI */
    put_bits(w, 0, 1);             /* SPS extensions */
    trailing_bits(w);
}

static void make_pps(BitWriter *w)
{
    put_ue(w, 0);                  /* PPS ID */
    put_ue(w, 0);                  /* SPS ID */
    put_bits(w, 0, 1);             /* dependent slices */
    put_bits(w, 0, 1);             /* output flag */
    put_bits(w, 0, 3);             /* extra slice-header bits */
    put_bits(w, 0, 1);             /* sign-data hiding */
    put_bits(w, 0, 1);             /* CABAC init */
    put_ue(w, 0);                  /* default L0 references - 1 */
    put_ue(w, 0);                  /* default L1 references - 1 */
    put_ue(w, 0);                  /* signed zero: init QP offset */
    put_bits(w, 0, 1);             /* constrained intra */
    put_bits(w, 0, 1);             /* transform skip */
    put_bits(w, 0, 1);             /* CU QP delta */
    put_ue(w, 0);                  /* signed zero: Cb offset */
    put_ue(w, 0);                  /* signed zero: Cr offset */
    put_bits(w, 0, 1);             /* slice chroma offsets */
    put_bits(w, 0, 1);             /* weighted prediction */
    put_bits(w, 0, 1);             /* weighted biprediction */
    put_bits(w, 0, 1);             /* transquant bypass */
    put_bits(w, 0, 1);             /* tiles */
    put_bits(w, 0, 1);             /* entropy synchronization */
    put_bits(w, 0, 1);             /* loop filter across slices */
    put_bits(w, 0, 1);             /* deblocking controls */
    put_bits(w, 0, 1);             /* PPS scaling list */
    put_bits(w, 0, 1);             /* reference-list modification */
    put_ue(w, 0);                  /* parallel merge level - 2 */
    put_bits(w, 0, 1);             /* slice-header extension */
    put_bits(w, 0, 1);             /* PPS extensions */
    trailing_bits(w);
}

static void make_b_slice(BitWriter *w, const uint8_t *data, size_t size,
                         uint32_t negative, uint32_t positive)
{
    uint32_t j, total = negative + positive;
    size_t k, tail = size < 64 ? size : 64;

    put_bits(w, 1, 1);             /* first slice in picture */
    put_ue(w, 0);                  /* PPS ID */
    put_ue(w, 0);                  /* B slice */
    put_bits(w, data[2], 8);      /* POC LSB */
    put_bits(w, 0, 1);             /* inline short-term RPS */
    put_bits(w, 1, 1);             /* inter-RPS prediction */
    put_ue(w, 0);                  /* predict from preceding RPS */
    put_bits(w, data[3] & 1U, 1); /* delta_rps_sign */
    put_ue(w, data[4]);           /* full-range abs_delta_rps_minus1 */

    for (j = 0; j <= total; ++j) {
        uint8_t flags = data[(5 + j) % size];
        unsigned used = (j == total) ? 1U : (flags & 1U);
        put_bits(w, used, 1);
        if (!used)
            put_bits(w, (flags >> 1) & 1U, 1);
    }

    put_bits(w, 0, 1);             /* default reference counts */
    put_bits(w, 0, 1);             /* mvd_l1_zero_flag */
    put_ue(w, 0);                  /* five_minus_max_num_merge_cand */
    put_ue(w, 0);                  /* signed zero: slice_qp_delta */
    for (k = 0; k < tail; ++k)
        put_bits(w, data[k], 8);
    trailing_bits(w);
}

static size_t encode_nal(uint8_t *out, size_t capacity, unsigned type,
                         const BitWriter *w)
{
    size_t i, n = 0;
    unsigned zeros = 0;

    if (w->overflow || (w->bits & 7) || capacity < 2)
        return 0;
    out[n++] = (uint8_t)(type << 1);
    out[n++] = 1;                  /* layer zero, temporal ID plus one */
    for (i = 0; i < w->bits / 8; ++i) {
        uint8_t byte = w->bytes[i];
        if (zeros >= 2 && byte <= 3) {
            if (n >= capacity)
                return 0;
            out[n++] = 3;          /* emulation-prevention byte */
            zeros = 0;
        }
        if (n >= capacity)
            return 0;
        out[n++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }
    return n;
}

static int parse_nal(const BitWriter *w, unsigned type, HEVCState *state)
{
    uint8_t nal[8192], nal_type = 0, temporal_id = 0, layer_id = 0;
    size_t length = encode_nal(nal, sizeof(nal), type, w);
    GF_BitStream *bs;
    int result;

    if (!length)
        return -1;
    bs = gf_bs_new(nal, length, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &nal_type,
                                   &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

static void test_predicted_rps(const uint8_t *data, size_t size,
                               uint32_t negative, uint32_t positive)
{
    HEVCState *state = (HEVCState *)calloc(1, sizeof(HEVCState));
    BitWriter *w = (BitWriter *)calloc(1, sizeof(BitWriter));

    if (!state || !w)
        goto done;

    make_vps(w);
    if (parse_nal(w, 32, state) < 0)
        goto done;

    memset(w, 0, sizeof(*w));
    make_sps(w, data, size, negative, positive);
    if (parse_nal(w, 33, state) < 0)
        goto done;

    memset(w, 0, sizeof(*w));
    make_pps(w);
    if (parse_nal(w, 34, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    memset(w, 0, sizeof(*w));
    make_b_slice(w, data, size, negative, positive);
    (void)parse_nal(w, 1, state);  /* TRAIL_R B slice */

done:
    free(w);
    free(state);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err error;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Preserve the reference target's byte-for-byte file input first. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (fp) {
        fwrite(data, size, 1, fp);
        fclose(fp);

        fs = gf_fs_new_defaults(0);
        if (fs) {
            (void)gf_fs_load_source(fs, filename, NULL, NULL, &error);
            (void)gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &error);
            (void)gf_fs_run(fs);
            gf_fs_del(fs);
        }
        unlink(filename);
    }

    if (size < 6)
        return 0;

    /* A reachable prior RPS, followed by full-range fuzzed RPS counts. */
    test_predicted_rps(data, size, 16, 0);
    test_predicted_rps(data, size, data[0], data[1]);
    return 0;
}