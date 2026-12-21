#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <string.h>

/* Construct HEVC RBSPs; GPAC, not this writer, parses the resulting NALs. */
typedef struct {
    uint8_t bytes[8192];
    size_t bits;
    int overflow;
} BitWriter;

static void bit(BitWriter *w, unsigned value)
{
    size_t pos = w->bits++;
    if (pos / 8 >= sizeof(w->bytes)) {
        w->overflow = 1;
        return;
    }
    if (value & 1)
        w->bytes[pos / 8] |= (uint8_t)(0x80u >> (pos & 7));
}

static void bits(BitWriter *w, uint64_t value, unsigned count)
{
    while (count)
        bit(w, (unsigned)((value >> --count) & 1));
}

static void ue(BitWriter *w, unsigned value)
{
    uint64_t code = (uint64_t)value + 1;
    unsigned width = 0, i;
    for (uint64_t n = code; n; n >>= 1) width++;
    for (i = 1; i < width; i++) bit(w, 0);
    bits(w, code, width);
}

static void finish_rbsp(BitWriter *w)
{
    bit(w, 1);
    while (w->bits & 7) bit(w, 0);
}

static void profile_tier_level(BitWriter *w)
{
    bits(w, 1, 8);           /* Main profile */
    bits(w, 0x40000000, 32); /* Main-profile compatibility */
    bits(w, 0xA, 4);         /* Progressive, frame-only */
    bits(w, 0, 44);
    bits(w, 120, 8);
}

static void emit_nal(FILE *fp, unsigned type, const BitWriter *w)
{
    static const uint8_t start_code[] = {0, 0, 0, 1};
    unsigned zeroes = 0;
    size_t i;

    if (w->overflow) return;
    fwrite(start_code, 1, sizeof(start_code), fp);
    fputc((int)(type << 1), fp);
    fputc(1, fp); /* nuh_layer_id=0, nuh_temporal_id_plus1=1 */

    for (i = 0; i < (w->bits + 7) / 8; i++) {
        uint8_t c = w->bytes[i];
        if (zeroes >= 2 && c <= 3) {
            fputc(3, fp);
            zeroes = 0;
        }
        fputc(c, fp);
        zeroes = c ? 0 : zeroes + 1;
    }
}

static void emit_vps(FILE *fp)
{
    BitWriter w = {{0}, 0, 0};
    bits(&w, 0, 4);
    bit(&w, 1);
    bit(&w, 1);
    bits(&w, 0, 6);
    bits(&w, 0, 3);
    bit(&w, 1);
    bits(&w, 0xffff, 16);
    profile_tier_level(&w);
    bit(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 6);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    finish_rbsp(&w);
    emit_nal(fp, 32, &w);
}

static void emit_sps(FILE *fp)
{
    BitWriter w = {{0}, 0, 0};
    bits(&w, 0, 4);
    bits(&w, 0, 3);
    bit(&w, 1);
    profile_tier_level(&w);
    ue(&w, 0); /* SPS ID */
    ue(&w, 1); /* 4:2:0 */
    ue(&w, 64);
    ue(&w, 64);
    bit(&w, 0); /* no conformance window */
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 4); /* eight POC-LSB bits */
    bit(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0); /* scaling lists */
    bit(&w, 0); /* AMP */
    bit(&w, 0); /* SAO */
    bit(&w, 0); /* PCM */
    ue(&w, 1);  /* one SPS short-term RPS */
    ue(&w, 1);  /* one negative picture */
    ue(&w, 0);
    ue(&w, 0);  /* delta_poc_s0_minus1 */
    bit(&w, 1); /* used_by_curr_pic_s0_flag */
    bit(&w, 0); /* long-term references */
    bit(&w, 0); /* temporal MVP */
    bit(&w, 1); /* strong intra smoothing */
    bit(&w, 0); /* VUI */
    bit(&w, 0); /* SPS extension */
    finish_rbsp(&w);
    emit_nal(fp, 33, &w);
}

static void emit_pps(FILE *fp)
{
    BitWriter w = {{0}, 0, 0};
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0); /* dependent slices */
    bit(&w, 0); /* output flag */
    bits(&w, 0, 3);
    bit(&w, 0); /* sign-data hiding */
    bit(&w, 0); /* CABAC init */
    ue(&w, 0);  /* one active L0 reference */
    ue(&w, 0);  /* one active L1 reference */
    ue(&w, 0);  /* init_qp_minus26, signed zero */
    bit(&w, 0); /* constrained intra */
    bit(&w, 0); /* transform skip */
    bit(&w, 0); /* CU QP delta */
    ue(&w, 0);  /* cb offset, signed zero */
    ue(&w, 0);  /* cr offset, signed zero */
    bit(&w, 0); /* slice chroma offsets */
    bit(&w, 0); /* weighted prediction */
    bit(&w, 0); /* weighted biprediction */
    bit(&w, 0); /* transquant bypass */
    bit(&w, 0); /* tiles */
    bit(&w, 0); /* entropy-coding sync */
    bit(&w, 0); /* loop filter across slices */
    bit(&w, 0); /* deblocking control */
    bit(&w, 0); /* PPS scaling list */
    bit(&w, 0); /* reference-list modification */
    ue(&w, 0);  /* parallel merge level */
    bit(&w, 0); /* slice-header extension */
    bit(&w, 0); /* PPS extension */
    finish_rbsp(&w);
    emit_nal(fp, 34, &w);
}

static void emit_slices(FILE *fp, const uint8_t *data, size_t size)
{
    BitWriter w = {{0}, 0, 0};
    unsigned negative = data[17];
    unsigned positive = data[18];
    unsigned i;

    /* Establish a picture before the inter slice. */
    bit(&w, 1);
    bit(&w, 0); /* no_output_of_prior_pics_flag */
    ue(&w, 0);
    ue(&w, 2);  /* I slice */
    ue(&w, 0);  /* slice_qp_delta, signed zero */
    finish_rbsp(&w);
    emit_nal(fp, 19, &w); /* IDR_W_RADL */

    memset(&w, 0, sizeof(w));
    bit(&w, 1); /* first_slice_segment_in_pic_flag */
    ue(&w, 0);
    ue(&w, (data[19] & 1) ? 0 : 1); /* B or P */
    bits(&w, 1, 8);                 /* slice_pic_order_cnt_lsb */

    /*
     * Keep the seed's zero/zero case on the valid SPS RPS. Otherwise place
     * the two *unclamped* fuzz-byte counts in the slice's explicit RPS.
     */
    if (negative || positive) {
        bit(&w, 0); /* short_term_ref_pic_set_sps_flag */
        bit(&w, 0); /* inter_ref_pic_set_prediction_flag */
        ue(&w, negative);
        ue(&w, positive);
        for (i = 0; i < negative + positive; i++) {
            ue(&w, data[(20 + i) % size] & 15);
            bit(&w, 1); /* used_by_curr_pic flag */
        }
    } else {
        bit(&w, 1); /* use the SPS's one-reference RPS */
    }

    bit(&w, 0); /* num_ref_idx_active_override_flag */
    if (data[19] & 1) bit(&w, 0); /* mvd_l1_zero_flag for B slice */
    ue(&w, 0);  /* five_minus_max_num_merge_cand */
    ue(&w, 0);  /* slice_qp_delta, signed zero */
    finish_rbsp(&w);
    emit_nal(fp, 1, &w); /* TRAIL_R */

    memset(&w, 0, sizeof(w));
    finish_rbsp(&w);
    emit_nal(fp, 36, &w); /* EOS: terminate the preceding Annex-B NAL */
}

static void run_source(const char *filename)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    GF_Filter *src, *sink;

    if (!fs) return;
    src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    sink = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
    if (src && sink)
        gf_fs_run(fs);
    gf_fs_stop(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char annex_filename[256], original_filename[256];
    FILE *fp;

    if (size < 20 || size > 1024 * 1024) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Run the distinct HEVC elementary-stream demux route first. */
    snprintf(annex_filename, sizeof(annex_filename),
             "/tmp/libfuzzer.%d.h265", (int)getpid());
    fp = fopen(annex_filename, "wb");
    if (fp) {
        emit_vps(fp);
        emit_sps(fp);
        emit_pps(fp);
        emit_slices(fp, data, size);
        if (fclose(fp) == 0)
            run_source(annex_filename);
        unlink(annex_filename);
    }

    /* Preserve the reference harness's exact raw-byte source mapping. */
    snprintf(original_filename, sizeof(original_filename),
             "/tmp/libfuzzer.%d", (int)getpid());
    fp = fopen(original_filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);
    run_source(original_filename);
    unlink(original_filename);
    return 0;
}