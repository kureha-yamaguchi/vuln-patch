#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    uint8_t bytes[8192];
    size_t bits;
} HEVCBits;

static void bit(HEVCBits *b, unsigned value)
{
    size_t pos = b->bits++;
    if (pos / 8 >= sizeof(b->bytes)) return;
    if (value & 1) b->bytes[pos / 8] |= (uint8_t)(0x80u >> (pos & 7));
}

static void bits(HEVCBits *b, uint32_t value, unsigned count)
{
    while (count) bit(b, (value >> --count) & 1);
}

static void ue(HEVCBits *b, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (uint32_t n = code; n; n >>= 1) width++;
    for (i = 1; i < width; i++) bit(b, 0);
    bits(b, code, width);
}

static void trailing(HEVCBits *b)
{
    bit(b, 1);
    while (b->bits & 7) bit(b, 0);
}

static void profile_tier_level(HEVCBits *b)
{
    bits(b, 0, 2);       /* general_profile_space */
    bit(b, 0);           /* general_tier_flag */
    bits(b, 1, 5);       /* Main profile */
    bits(b, 0x60000000u, 32);
    bit(b, 1);           /* progressive_source_flag */
    bit(b, 0);
    bit(b, 0);
    bit(b, 1);           /* frame_only_constraint_flag */
    bits(b, 0, 32);
    bits(b, 0, 12);
    bits(b, 120, 8);     /* general_level_idc */
}

static void make_vps(HEVCBits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0, 4);
    bit(b, 1);
    bit(b, 1);
    bits(b, 0, 6);
    bits(b, 0, 3);
    bit(b, 1);
    bits(b, 0xffff, 16);
    profile_tier_level(b);
    bit(b, 1);
    ue(b, 4);
    ue(b, 0);
    ue(b, 0);
    bits(b, 0, 6);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    trailing(b);
}

static void make_sps(HEVCBits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0, 4);
    bits(b, 0, 3);
    bit(b, 1);
    profile_tier_level(b);
    ue(b, 0);           /* sps_seq_parameter_set_id */
    ue(b, 1);           /* chroma_format_idc */
    ue(b, 64);
    ue(b, 64);
    bit(b, 0);          /* conformance_window_flag */
    ue(b, 0);
    ue(b, 0);
    ue(b, 4);           /* eight-bit POC LSB */
    bit(b, 1);          /* sub-layer ordering info present */
    ue(b, 4);
    ue(b, 0);
    ue(b, 0);
    ue(b, 0);
    ue(b, 3);
    ue(b, 0);
    ue(b, 3);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);          /* scaling list */
    bit(b, 0);          /* AMP */
    bit(b, 0);          /* SAO */
    bit(b, 0);          /* PCM */
    ue(b, 0);           /* RPS is specified in the slice, not the SPS */
    bit(b, 0);          /* long-term references */
    bit(b, 0);          /* temporal MVP */
    bit(b, 1);          /* strong intra smoothing */
    bit(b, 0);          /* VUI */
    bit(b, 0);          /* SPS extension */
    trailing(b);
}

static void make_pps(HEVCBits *b)
{
    memset(b, 0, sizeof(*b));
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);          /* dependent slice segments */
    bit(b, 0);          /* output flag */
    bits(b, 0, 3);      /* extra slice header bits */
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);           /* one default L0 reference */
    ue(b, 0);           /* one default L1 reference */
    ue(b, 0);           /* signed init_qp_minus26 = 0 */
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);           /* signed chroma offsets = 0 */
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 1);          /* loop filter across slices */
    bit(b, 0);          /* deblocking filter control */
    bit(b, 0);          /* scaling list */
    bit(b, 0);          /* list modification */
    ue(b, 0);
    bit(b, 0);          /* slice header extension */
    bit(b, 0);          /* PPS extension */
    trailing(b);
}

static void make_slice(HEVCBits *b, const uint8_t *data, size_t size)
{
    unsigned negative = data[0];
    unsigned positive = data[1];
    unsigned use_others = data[2] & 1;
    unsigned is_b = data[3] & 1;
    unsigned i;

    memset(b, 0, sizeof(*b));
    bit(b, 1);          /* first_slice_segment_in_pic_flag */
    ue(b, 0);           /* PPS id */
    ue(b, is_b ? 0 : 1);/* B or P slice */
    bits(b, data[4], 8);
    bit(b, 0);          /* explicit short-term RPS */
    ue(b, negative);    /* unbounded-by-array fuzz-controlled counts */
    ue(b, positive);
    for (i = 0; i < negative + positive; i++) {
        ue(b, 0);       /* delta_poc_s0/s1_minus1 */
        bit(b, (i == 0) || use_others);
    }
    bit(b, 0);          /* num_ref_idx_active_override_flag */
    if (is_b) bit(b, 0);/* mvd_l1_zero_flag */
    ue(b, 0);           /* five_minus_max_num_merge_cand */
    ue(b, 0);           /* signed slice_qp_delta = 0 */
    bit(b, 1);          /* loop filter across slices */
    trailing(b);

    /* Retain mutation space as slice data without changing the RPS layout. */
    for (i = 5; i < size && i < 517 && b->bits + 8 < sizeof(b->bytes) * 8; i++)
        bits(b, data[i], 8);
}

static void write_nal(FILE *fp, uint8_t type, const HEVCBits *b)
{
    static const uint8_t start_code[4] = {0, 0, 0, 1};
    unsigned zeroes = 0;
    size_t i, length = (b->bits + 7) / 8;

    fwrite(start_code, 1, sizeof(start_code), fp);
    fputc(type << 1, fp);
    fputc(1, fp);       /* layer 0, temporal_id_plus1 = 1 */

    if (length > sizeof(b->bytes)) length = sizeof(b->bytes);
    for (i = 0; i < length; i++) {
        uint8_t c = b->bytes[i];
        if (zeroes >= 2 && c <= 3) {
            fputc(3, fp); /* emulation-prevention byte */
            zeroes = 0;
        }
        fputc(c, fp);
        zeroes = c == 0 ? zeroes + 1 : 0;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256], elementary[256];
    GF_Err e;
    GF_FilterSession *fs;
    GF_Filter *src, *insp;
    FILE *fp;
    HEVCBits b;

    if (size < 5) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(elementary, "/tmp/libfuzzer.%d.h265", getpid());

    /* Exercise Annex-B HEVC demuxing before replaying the original input. */
    fp = fopen(elementary, "wb");
    if (fp) {
        make_vps(&b);
        write_nal(fp, 32, &b);
        make_sps(&b);
        write_nal(fp, 33, &b);
        make_pps(&b);
        write_nal(fp, 34, &b);
        make_slice(&b, data, size);
        write_nal(fp, 1, &b);
        fclose(fp);

        fs = gf_fs_new_defaults(0);
        if (fs) {
            src = gf_fs_load_source(fs, elementary, NULL, NULL, &e);
            /* BS analysis explicitly requests full slice-header parsing. */
            insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            if (src && insp) gf_fs_run(fs);
            gf_fs_del(fs);
        }
        unlink(elementary);
    }

    /* Preserve the reference target's exact bytes-to-source mapping. */
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        if (src && insp) gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);
    return 0;
}