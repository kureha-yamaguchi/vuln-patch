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
    u8 bytes[4096];
    unsigned bits;
    int overflow;
} BitWriter;

static void put_bits(BitWriter *w, u32 value, unsigned count)
{
    unsigned i;
    for (i = count; i; --i) {
        unsigned byte = w->bits / 8;
        if (byte >= sizeof(w->bytes)) {
            w->overflow = 1;
            return;
        }
        if ((value >> (i - 1)) & 1)
            w->bytes[byte] |= (u8)(0x80u >> (w->bits & 7));
        ++w->bits;
    }
}

static void put_ue(BitWriter *w, u32 value)
{
    u32 code = value + 1;
    unsigned leading = 0;
    u32 tmp = code;
    while (tmp >>= 1)
        ++leading;
    put_bits(w, 0, leading);
    put_bits(w, code, leading + 1);
}

static void finish_rbsp(BitWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits & 7)
        put_bits(w, 0, 1);
}

static void put_profile(BitWriter *w)
{
    put_bits(w, 0, 2);          /* profile_space */
    put_bits(w, 0, 1);          /* tier */
    put_bits(w, 1, 5);          /* Main profile */
    put_bits(w, 0x60000000u, 32);
    put_bits(w, 1, 1);          /* progressive */
    put_bits(w, 0, 1);          /* interlaced */
    put_bits(w, 0, 1);          /* non-packed */
    put_bits(w, 1, 1);          /* frame-only */
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);
    put_bits(w, 120, 8);        /* level */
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
    put_profile(w);
    put_bits(w, 1, 1);          /* sub-layer ordering present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);          /* max_layer_id */
    put_ue(w, 0);               /* layer sets minus one */
    put_bits(w, 0, 1);          /* timing information */
    put_bits(w, 0, 1);          /* extension */
    finish_rbsp(w);
}

static void make_sps(BitWriter *w)
{
    unsigned i;

    put_bits(w, 0, 4);          /* VPS ID */
    put_bits(w, 0, 3);          /* max sub-layers minus one */
    put_bits(w, 1, 1);
    put_profile(w);
    put_ue(w, 0);               /* SPS ID */
    put_ue(w, 1);               /* 4:2:0 */
    put_ue(w, 64);              /* width */
    put_ue(w, 64);              /* height */
    put_bits(w, 0, 1);          /* conformance window */
    put_ue(w, 0);               /* luma depth minus eight */
    put_ue(w, 0);               /* chroma depth minus eight */
    put_ue(w, 4);               /* eight-bit POC LSB */
    put_bits(w, 1, 1);          /* sub-layer ordering present */
    put_ue(w, 15);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);               /* min coding block size */
    put_ue(w, 3);               /* max/min coding block difference */
    put_ue(w, 0);               /* min transform block size */
    put_ue(w, 3);               /* max/min transform difference */
    put_ue(w, 0);               /* inter transform hierarchy depth */
    put_ue(w, 0);               /* intra transform hierarchy depth */
    put_bits(w, 0, 1);          /* scaling list */
    put_bits(w, 0, 1);          /* AMP */
    put_bits(w, 0, 1);          /* SAO */
    put_bits(w, 0, 1);          /* PCM */

    put_ue(w, 1);               /* one prior short-term RPS */
    put_ue(w, 15);              /* negative pictures in prior RPS */
    put_ue(w, 1);               /* positive pictures in prior RPS */
    for (i = 0; i < 15; ++i) {
        put_ue(w, 0);           /* successive negative POC deltas */
        put_bits(w, 1, 1);
    }
    put_ue(w, 0);               /* positive POC delta */
    put_bits(w, 1, 1);

    put_bits(w, 0, 1);          /* long-term references */
    put_bits(w, 0, 1);          /* temporal MVP */
    put_bits(w, 1, 1);          /* strong intra smoothing */
    put_bits(w, 0, 1);          /* VUI */
    put_bits(w, 0, 1);          /* SPS extension */
    finish_rbsp(w);
}

static void make_pps(BitWriter *w)
{
    put_ue(w, 0);               /* PPS ID */
    put_ue(w, 0);               /* SPS ID */
    put_bits(w, 0, 1);          /* dependent slice segments */
    put_bits(w, 0, 1);          /* output flag */
    put_bits(w, 0, 3);          /* extra slice-header bits */
    put_bits(w, 0, 1);          /* sign-data hiding */
    put_bits(w, 0, 1);          /* CABAC init */
    put_ue(w, 0);               /* default L0 active minus one */
    put_ue(w, 0);               /* default L1 active minus one */
    put_ue(w, 0);               /* signed init QP offset: zero */
    put_bits(w, 0, 1);          /* constrained intra prediction */
    put_bits(w, 0, 1);          /* transform skip */
    put_bits(w, 0, 1);          /* CU QP delta */
    put_ue(w, 0);               /* signed Cb QP offset: zero */
    put_ue(w, 0);               /* signed Cr QP offset: zero */
    put_bits(w, 0, 1);          /* slice chroma QP offsets */
    put_bits(w, 0, 1);          /* weighted prediction */
    put_bits(w, 0, 1);          /* weighted biprediction */
    put_bits(w, 0, 1);          /* transquant bypass */
    put_bits(w, 0, 1);          /* tiles */
    put_bits(w, 0, 1);          /* entropy-coding synchronization */
    put_bits(w, 0, 1);          /* loop filter across slices */
    put_bits(w, 0, 1);          /* deblocking control */
    put_bits(w, 0, 1);          /* PPS scaling list */
    put_bits(w, 0, 1);          /* reference-list modification */
    put_ue(w, 0);               /* parallel merge level minus two */
    put_bits(w, 0, 1);          /* slice-header extension */
    put_bits(w, 0, 1);          /* PPS extension */
    finish_rbsp(w);
}

static void make_b_slice(BitWriter *w, const uint8_t *data,
                         size_t size, unsigned variant)
{
    unsigned j;

    put_bits(w, 1, 1);          /* first slice in picture */
    put_ue(w, 0);               /* PPS ID */
    put_ue(w, 0);               /* B slice */
    put_bits(w, data[2], 8);    /* POC LSB */
    put_bits(w, 0, 1);          /* RPS is in the slice, not the SPS */

    put_bits(w, 1, 1);          /* inter-RPS prediction */
    put_ue(w, 0);               /* predict from the prior SPS RPS */
    put_bits(w, data[4] & 1, 1);
    put_ue(w, variant ? data[1] : data[3]);

    /* The prior RPS has 16 pictures. Include its 17 prediction
       candidates; the input controls which are used by this B slice. */
    for (j = 0; j < 17; ++j) {
        unsigned used =
            (data[5 + (j % (size - 5))] >> (j & 7)) & 1;
        put_bits(w, used, 1);
        if (!used) {
            unsigned keep = variant
                ? ((data[5 + ((j + 17) % (size - 5))] >> (j & 7)) & 1)
                : 1;
            put_bits(w, keep, 1);
        }
    }

    put_bits(w, 0, 1);          /* use default active reference counts */
    put_bits(w, 0, 1);          /* mvd_l1_zero_flag */
    put_ue(w, 0);               /* five_minus_max_num_merge_cand */
    put_ue(w, 0);               /* signed slice_qp_delta: zero */
    finish_rbsp(w);
}

static s32 parse_nal(BitWriter *w, u8 type, HEVCState *state)
{
    u8 nal[6144];
    size_t i, out = 2, rbsp_size;
    unsigned zero_count = 0;
    GF_BitStream *bs;
    u8 parsed_type = 0, temporal_id = 0, layer_id = 0;
    s32 result;

    if (w->overflow)
        return -1;

    nal[0] = (u8)(type << 1);
    nal[1] = 1;                 /* nuh_temporal_id_plus1 */
    rbsp_size = (w->bits + 7) / 8;

    for (i = 0; i < rbsp_size; ++i) {
        u8 byte = w->bytes[i];
        if (zero_count >= 2 && byte <= 3) {
            if (out >= sizeof(nal))
                return -1;
            nal[out++] = 3;     /* emulation-prevention byte */
            zero_count = 0;
        }
        if (out >= sizeof(nal))
            return -1;
        nal[out++] = byte;
        zero_count = byte ? 0 : zero_count + 1;
    }

    bs = gf_bs_new(nal, out, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &parsed_type,
                                   &temporal_id, &layer_id);
    gf_bs_del(bs);
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err e;
    HEVCState *state;
    BitWriter w;

    if (size > 1024 * 1024)
        return 0;

    /* Preserve the reference target's unmodified bytes-to-file mapping
       before exploring the independent bitstream-parser entry point. */
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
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
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    if (size < 24)
        return 0;

    state = (HEVCState *)calloc(1, sizeof(*state));
    if (!state)
        return 0;

    memset(&w, 0, sizeof(w));
    make_vps(&w);
    (void)parse_nal(&w, 32, state);

    memset(&w, 0, sizeof(w));
    make_sps(&w);
    if (parse_nal(&w, 33, state) < 0)
        goto done;

    memset(&w, 0, sizeof(w));
    make_pps(&w);
    if (parse_nal(&w, 34, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;

    memset(&w, 0, sizeof(w));
    make_b_slice(&w, data, size, 0);
    if (parse_nal(&w, 1, state) >= 0) {
        memset(&w, 0, sizeof(w));
        make_b_slice(&w, data, size, 1);
        (void)parse_nal(&w, 1, state);
    }

done:
    free(state);
    return 0;
}