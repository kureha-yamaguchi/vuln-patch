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
    u8 bytes[1024];
    size_t bits;
} NalWriter;

static void write_bits(NalWriter *w, uint64_t value, unsigned count)
{
    while (count) {
        unsigned shift = --count;
        size_t byte = w->bits / 8;
        if (byte >= sizeof(w->bytes))
            return;
        if (value & (UINT64_C(1) << shift))
            w->bytes[byte] |= (u8)(1u << (7 - (w->bits % 8)));
        ++w->bits;
    }
}

static void write_ue(NalWriter *w, unsigned value)
{
    unsigned code = value + 1;
    unsigned width = 0;
    unsigned tmp = code;
    while (tmp) {
        ++width;
        tmp >>= 1;
    }
    write_bits(w, 0, width - 1);
    write_bits(w, code, width);
}

static void finish_rbsp(NalWriter *w)
{
    write_bits(w, 1, 1);
    while (w->bits % 8)
        write_bits(w, 0, 1);
}

static void nal_header(NalWriter *w, unsigned type)
{
    write_bits(w, type << 1, 8);
    write_bits(w, 1, 8);
}

static void profile_tier_level(NalWriter *w)
{
    write_bits(w, 0, 2);          /* profile_space */
    write_bits(w, 0, 1);          /* tier_flag */
    write_bits(w, 1, 5);          /* Main profile */
    write_bits(w, 0x60000000u, 32);
    write_bits(w, 0, 48);         /* constraint flags */
    write_bits(w, 120, 8);        /* level_idc */
}

static void make_vps(NalWriter *w)
{
    memset(w, 0, sizeof(*w));
    nal_header(w, 32);
    write_bits(w, 0, 4);
    write_bits(w, 1, 1);
    write_bits(w, 1, 1);
    write_bits(w, 0, 6);
    write_bits(w, 0, 3);
    write_bits(w, 1, 1);
    write_bits(w, 0xffff, 16);
    profile_tier_level(w);
    write_bits(w, 0, 1);
    write_ue(w, 4);
    write_ue(w, 0);
    write_ue(w, 0);
    write_bits(w, 0, 6);
    write_ue(w, 0);
    write_bits(w, 0, 1);
    write_bits(w, 0, 1);
    finish_rbsp(w);
}

static void make_sps(NalWriter *w)
{
    memset(w, 0, sizeof(*w));
    nal_header(w, 33);
    write_bits(w, 0, 4);
    write_bits(w, 0, 3);
    write_bits(w, 1, 1);
    profile_tier_level(w);

    write_ue(w, 0);               /* sps_seq_parameter_set_id */
    write_ue(w, 1);               /* chroma_format_idc */
    write_ue(w, 64);
    write_ue(w, 64);
    write_bits(w, 0, 1);          /* conformance_window_flag */
    write_ue(w, 0);               /* bit_depth_luma_minus8 */
    write_ue(w, 0);               /* bit_depth_chroma_minus8 */
    write_ue(w, 4);               /* 8-bit POC LSB */
    write_bits(w, 0, 1);          /* sub_layer_ordering_info_present */
    write_ue(w, 4);
    write_ue(w, 0);
    write_ue(w, 0);

    write_ue(w, 0);               /* min coding block size */
    write_ue(w, 3);               /* max coding block size */
    write_ue(w, 0);               /* min transform block size */
    write_ue(w, 3);               /* max transform block size */
    write_ue(w, 0);
    write_ue(w, 0);
    write_bits(w, 0, 1);          /* scaling lists */
    write_bits(w, 1, 1);          /* AMP */
    write_bits(w, 0, 1);          /* SAO */
    write_bits(w, 0, 1);          /* PCM */

    write_ue(w, 1);               /* one baseline short-term RPS */
    write_ue(w, 1);               /* one negative picture */
    write_ue(w, 0);
    write_ue(w, 0);               /* delta_poc_s0_minus1 */
    write_bits(w, 1, 1);          /* used_by_curr_pic_s0_flag */

    write_bits(w, 0, 1);          /* long-term pictures */
    write_bits(w, 0, 1);          /* temporal MVP */
    write_bits(w, 1, 1);          /* strong intra smoothing */
    write_bits(w, 0, 1);          /* VUI */
    write_bits(w, 0, 1);          /* SPS extension */
    finish_rbsp(w);
}

static void make_pps(NalWriter *w)
{
    memset(w, 0, sizeof(*w));
    nal_header(w, 34);
    write_ue(w, 0);               /* pps_pic_parameter_set_id */
    write_ue(w, 0);               /* pps_seq_parameter_set_id */
    write_bits(w, 0, 1);          /* dependent slices */
    write_bits(w, 0, 1);          /* output flag */
    write_bits(w, 0, 3);          /* extra slice header bits */
    write_bits(w, 0, 1);          /* sign data hiding */
    write_bits(w, 0, 1);          /* CABAC init */
    write_ue(w, 0);               /* L0 default active minus one */
    write_ue(w, 0);               /* L1 default active minus one */
    write_ue(w, 0);               /* init_qp_minus26: se(0) */
    write_bits(w, 0, 1);          /* constrained intra */
    write_bits(w, 0, 1);          /* transform skip */
    write_bits(w, 0, 1);          /* CU QP delta */
    write_ue(w, 0);               /* cb_qp_offset: se(0) */
    write_ue(w, 0);               /* cr_qp_offset: se(0) */
    write_bits(w, 0, 1);          /* slice chroma QP offsets */
    write_bits(w, 0, 1);          /* weighted prediction */
    write_bits(w, 0, 1);          /* weighted biprediction */
    write_bits(w, 0, 1);          /* transquant bypass */
    write_bits(w, 0, 1);          /* tiles */
    write_bits(w, 0, 1);          /* entropy coding sync */
    write_bits(w, 1, 1);          /* loop filter across slices */
    write_bits(w, 0, 1);          /* deblocking filter control */
    write_bits(w, 0, 1);          /* scaling list data */
    write_bits(w, 0, 1);          /* list modification */
    write_ue(w, 0);               /* parallel merge level minus two */
    write_bits(w, 0, 1);          /* slice header extension */
    write_bits(w, 0, 1);          /* PPS extension */
    finish_rbsp(w);
}

static void make_slice(NalWriter *w, const uint8_t *data, size_t size)
{
    unsigned negative = data[0];
    unsigned positive = data[1];
    unsigned slice_type = (data[2] & 1) ? 0 : 1; /* B or P */
    unsigned use_sps_rps = !negative && !positive;
    unsigned i;

    memset(w, 0, sizeof(*w));
    nal_header(w, 1);             /* TRAIL_R */
    write_bits(w, 1, 1);          /* first slice segment */
    write_ue(w, 0);               /* PPS ID */
    write_ue(w, slice_type);
    write_bits(w, data[3], 8);    /* pic_order_cnt_lsb */
    write_bits(w, use_sps_rps, 1);

    if (!use_sps_rps) {
        write_bits(w, 0, 1);      /* explicit, not inter-RPS predicted */
        write_ue(w, negative);
        write_ue(w, positive);
        for (i = 0; i < negative; ++i) {
            write_ue(w, 0);
            write_bits(w, 1, 1);
        }
        for (i = 0; i < positive; ++i) {
            write_ue(w, 0);
            write_bits(w, 1, 1);
        }
    }

    write_bits(w, 0, 1);          /* default active reference counts */
    if (slice_type == 0)
        write_bits(w, 0, 1);      /* mvd_l1_zero_flag */
    write_ue(w, 0);               /* five_minus_max_num_merge_cand */
    write_ue(w, 0);               /* slice_qp_delta: se(0) */
    write_bits(w, 1, 1);          /* loop filter across slices */
    finish_rbsp(w);

    /* Keep additional fuzz bytes in the NAL payload without altering the
       original input's separate file-to-source mapping below. */
    if (size > 4) {
        size_t length = size - 4;
        size_t available = sizeof(w->bytes) - w->bits / 8;
        if (length > 64)
            length = 64;
        if (length > available)
            length = available;
        memcpy(w->bytes + w->bits / 8, data + 4, length);
        w->bits += length * 8;
    }
}

static void inspect_nal(FILE *dump, HEVCState *hevc, NalWriter *w)
{
    gf_inspect_dump_nalu(dump, w->bytes, (u32)(w->bits / 8),
                         GF_FALSE, hevc, NULL, NULL, 0,
                         GF_FALSE, GF_FALSE);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    GF_Err e;
    FILE *fp;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Exercise direct NAL inspection before the seeded file's inspect graph.
       The two complete parameter sets establish state for the fuzz-controlled
       explicit RPS in a non-I slice. */
    if (size >= 4) {
        HEVCState *hevc = (HEVCState *)calloc(1, sizeof(*hevc));
        FILE *dump = fopen("/dev/null", "w");
        if (hevc && dump) {
            NalWriter nal;
            hevc->full_slice_header_parse = GF_TRUE;
            make_vps(&nal);
            inspect_nal(dump, hevc, &nal);
            make_sps(&nal);
            inspect_nal(dump, hevc, &nal);
            make_pps(&nal);
            inspect_nal(dump, hevc, &nal);
            make_slice(&nal, data, size);
            inspect_nal(dump, hevc, &nal);
        }
        if (dump)
            fclose(dump);
        free(hevc);
    }

    /* Preserve the reference harness's exact mapping of the PoC to its
       source file and its original inspect analysis mode. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, filename, NULL, NULL, &e);
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    unlink(filename);
    return 0;
}