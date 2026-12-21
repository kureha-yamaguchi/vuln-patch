#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

#include <stdint.h>
#include <stdlib.h>

/* Public inspection entry point. */
GF_EXPORT void gf_inspect_dump_nalu(FILE *dump, u8 *ptr, u32 ptr_size,
                                    Bool is_svc, HEVCState *hevc,
                                    AVCState *avc, VVCState *vvc,
                                    u32 nalh_size, Bool dump_crc,
                                    Bool is_encrypted);

typedef struct {
    uint8_t bytes[2048];
    size_t bits;
} NALBits;

static void put_bit(NALBits *b, unsigned value)
{
    size_t pos = b->bits++;
    if (pos / 8 < sizeof(b->bytes) && value)
        b->bytes[pos / 8] |= (uint8_t)(0x80u >> (pos % 8));
}

static void put_bits(NALBits *b, unsigned value, unsigned count)
{
    while (count--)
        put_bit(b, (value >> count) & 1u);
}

static void put_ue(NALBits *b, unsigned value)
{
    unsigned code = value + 1;
    unsigned width = 0;
    unsigned v = code;

    while (v) {
        width++;
        v >>= 1;
    }
    for (unsigned i = 1; i < width; i++)
        put_bit(b, 0);
    put_bits(b, code, width);
}

static void finish_rbsp(NALBits *b)
{
    put_bit(b, 1);
    while (b->bits & 7)
        put_bit(b, 0);
}

/* Add HEVC emulation-prevention bytes to the generated RBSP. */
static size_t make_nal(uint8_t *out, size_t capacity, unsigned type,
                       NALBits *b)
{
    size_t length = 2;
    unsigned zeros = 0;

    if (capacity < 2 || b->bits / 8 > sizeof(b->bytes))
        return 0;
    out[0] = (uint8_t)(type << 1);
    out[1] = 1; /* nuh_layer_id=0, nuh_temporal_id_plus1=1 */

    for (size_t i = 0; i < b->bits / 8; i++) {
        uint8_t byte = b->bytes[i];
        if (zeros >= 2 && byte <= 3) {
            if (length == capacity)
                return 0;
            out[length++] = 3;
            zeros = 0;
        }
        if (length == capacity)
            return 0;
        out[length++] = byte;
        zeros = byte ? 0 : zeros + 1;
    }
    return length;
}

static void put_ptl(NALBits *b)
{
    put_bits(b, 1, 8);          /* profile space, tier, profile_idc */
    put_bits(b, 0x60000000u, 32);
    put_bits(b, 0, 16);
    put_bits(b, 0, 16);
    put_bits(b, 0, 16);         /* constraint flags */
    put_bits(b, 120, 8);        /* general_level_idc */
}

static size_t make_vps(uint8_t *out, size_t capacity)
{
    NALBits b = {{0}, 0};

    put_bits(&b, 0, 4);
    put_bit(&b, 1);
    put_bit(&b, 1);
    put_bits(&b, 0, 6);
    put_bits(&b, 0, 3);
    put_bit(&b, 1);
    put_bits(&b, 0xffff, 16);
    put_ptl(&b);
    put_bit(&b, 1);             /* ordering info for every sublayer */
    put_ue(&b, 4);
    put_ue(&b, 0);
    put_ue(&b, 0);
    put_bits(&b, 0, 6);         /* vps_max_layer_id */
    put_ue(&b, 0);              /* vps_num_layer_sets_minus1 */
    put_bit(&b, 0);             /* no timing info */
    put_bit(&b, 0);             /* no extension */
    finish_rbsp(&b);
    return make_nal(out, capacity, 32, &b);
}

static size_t make_sps(uint8_t *out, size_t capacity)
{
    NALBits b = {{0}, 0};

    put_bits(&b, 0, 4);         /* VPS id */
    put_bits(&b, 0, 3);         /* one temporal sublayer */
    put_bit(&b, 1);
    put_ptl(&b);
    put_ue(&b, 0);              /* SPS id */
    put_ue(&b, 1);              /* 4:2:0 */
    put_ue(&b, 64);             /* width */
    put_ue(&b, 64);             /* height */
    put_bit(&b, 0);             /* no conformance window */
    put_ue(&b, 0);              /* luma bit depth minus 8 */
    put_ue(&b, 0);              /* chroma bit depth minus 8 */
    put_ue(&b, 4);              /* eight POC LSB bits */
    put_bit(&b, 0);             /* sublayer ordering info */
    put_ue(&b, 4);
    put_ue(&b, 0);
    put_ue(&b, 0);
    put_ue(&b, 0);              /* min coding block size */
    put_ue(&b, 3);              /* max/min coding block size */
    put_ue(&b, 0);              /* min transform block size */
    put_ue(&b, 3);              /* max/min transform block size */
    put_ue(&b, 0);              /* inter transform depth */
    put_ue(&b, 0);              /* intra transform depth */
    put_bit(&b, 0);             /* scaling lists */
    put_bit(&b, 0);             /* AMP */
    put_bit(&b, 0);             /* SAO */
    put_bit(&b, 0);             /* PCM */
    put_ue(&b, 1);              /* one SPS short-term RPS */
    put_ue(&b, 0);              /* no negative pictures in SPS RPS */
    put_ue(&b, 0);              /* no positive pictures in SPS RPS */
    put_bit(&b, 0);             /* no long-term pictures */
    put_bit(&b, 0);             /* no temporal MVP */
    put_bit(&b, 1);             /* strong intra smoothing */
    put_bit(&b, 0);             /* no VUI */
    put_bit(&b, 0);             /* no SPS extension */
    finish_rbsp(&b);
    return make_nal(out, capacity, 33, &b);
}

static size_t make_pps(uint8_t *out, size_t capacity)
{
    NALBits b = {{0}, 0};

    put_ue(&b, 0);              /* PPS id */
    put_ue(&b, 0);              /* SPS id */
    put_bit(&b, 0);             /* dependent slice segments */
    put_bit(&b, 0);             /* output flag */
    put_bits(&b, 0, 3);         /* extra slice-header bits */
    put_bit(&b, 0);             /* sign-data hiding */
    put_bit(&b, 0);             /* CABAC init */
    put_ue(&b, 0);              /* default L0 references minus 1 */
    put_ue(&b, 0);              /* default L1 references minus 1 */
    put_ue(&b, 0);              /* init_qp_minus26: signed zero */
    put_bit(&b, 0);             /* constrained intra prediction */
    put_bit(&b, 0);             /* transform skip */
    put_bit(&b, 0);             /* CU QP delta */
    put_ue(&b, 0);              /* chroma QP offset: signed zero */
    put_ue(&b, 0);              /* chroma QP offset: signed zero */
    put_bit(&b, 0);             /* slice chroma QP offsets */
    put_bit(&b, 0);             /* weighted prediction */
    put_bit(&b, 0);             /* weighted biprediction */
    put_bit(&b, 0);             /* transquant bypass */
    put_bit(&b, 0);             /* tiles */
    put_bit(&b, 0);             /* entropy coding sync */
    put_bit(&b, 1);             /* loop filter across slices */
    put_bit(&b, 0);             /* deblocking filter control */
    put_bit(&b, 0);             /* PPS scaling lists */
    put_bit(&b, 0);             /* reference-list modification */
    put_ue(&b, 0);              /* parallel merge level minus 2 */
    put_bit(&b, 0);             /* slice-header extension */
    put_bit(&b, 0);             /* PPS extension */
    finish_rbsp(&b);
    return make_nal(out, capacity, 34, &b);
}

static size_t make_slice(uint8_t *out, size_t capacity,
                         const uint8_t *data, size_t size)
{
    NALBits b = {{0}, 0};
    unsigned negative = data[0];
    unsigned positive = data[1];

    put_bit(&b, 1);             /* first slice segment */
    put_ue(&b, 0);              /* PPS id */
    put_ue(&b, (data[2] & 1) ? 0 : 1); /* B or P slice */
    put_bits(&b, data[3], 8);   /* POC LSB */
    put_bit(&b, 0);             /* explicit, rather than SPS, RPS */
    put_bit(&b, 0);             /* no inter-RPS prediction */

    /* Both counts retain their complete fuzz-controlled 0..255 range. */
    put_ue(&b, negative);
    put_ue(&b, positive);
    for (unsigned i = 0; i < negative + positive; i++) {
        put_ue(&b, 0);          /* delta_poc_minus1 */
        put_bit(&b, i == 0 ? 1 : (data[(4 + i) % size] & 1));
    }

    put_bit(&b, 0);             /* default active reference counts */
    if (data[2] & 1)
        put_bit(&b, 0);         /* mvd_l1_zero_flag */
    put_ue(&b, 0);              /* five_minus_max_num_merge_cand */
    put_ue(&b, 0);              /* slice_qp_delta: signed zero */
    put_bit(&b, 1);             /* loop filter across slices */
    finish_rbsp(&b);
    return make_nal(out, capacity, 1, &b); /* TRAIL_R */
}

static void inspect_generated_nals(const uint8_t *data, size_t size)
{
    uint8_t nal[3072];
    size_t length;
    HEVCState *hevc;
    FILE *dump;

    if (size < 5)
        return;

    hevc = (HEVCState *)calloc(1, sizeof(*hevc));
    if (!hevc)
        return;
    dump = fopen("/dev/null", "w");
    if (!dump)
        dump = stderr;

    hevc->full_slice_header_parse = GF_TRUE;

    length = make_vps(nal, sizeof(nal));
    if (length)
        gf_inspect_dump_nalu(dump, nal, (u32)length, GF_FALSE,
                             hevc, NULL, NULL, 0, GF_FALSE, GF_FALSE);
    length = make_sps(nal, sizeof(nal));
    if (length)
        gf_inspect_dump_nalu(dump, nal, (u32)length, GF_FALSE,
                             hevc, NULL, NULL, 0, GF_FALSE, GF_FALSE);
    length = make_pps(nal, sizeof(nal));
    if (length)
        gf_inspect_dump_nalu(dump, nal, (u32)length, GF_FALSE,
                             hevc, NULL, NULL, 0, GF_FALSE, GF_FALSE);

    /* A zero-reference P/B slice is not needed to test RPS array bounds. */
    if ((data[0] || data[1]) &&
        hevc->last_parsed_sps_id >= 0 &&
        hevc->last_parsed_pps_id >= 0) {
        length = make_slice(nal, sizeof(nal), data, size);
        if (length)
            gf_inspect_dump_nalu(dump, nal, (u32)length, GF_FALSE,
                                 hevc, NULL, NULL, 0, GF_FALSE, GF_FALSE);
    }

    if (dump != stderr)
        fclose(dump);
    free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;
    FILE *fp;
    GF_FilterSession *fs;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* Exercise direct NAL inspection before the original packet route. */
    inspect_generated_nals(data, size);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    return 0;
}