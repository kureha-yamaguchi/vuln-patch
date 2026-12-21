#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

#define NAL_CAP 4096

typedef struct {
    u8 bytes[NAL_CAP];
    size_t bits;
    int overflow;
} NALWriter;

static void put_bit(NALWriter *w, unsigned bit)
{
    size_t byte = w->bits / 8;
    if (byte >= NAL_CAP) {
        w->overflow = 1;
        return;
    }
    if (bit)
        w->bytes[byte] |= (u8)(0x80u >> (w->bits & 7));
    w->bits++;
}

static void put_bits(NALWriter *w, uint32_t value, unsigned count)
{
    while (count)
        put_bit(w, (value >> --count) & 1u);
}

static void put_ue(NALWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned leading = 0, i;

    for (i = code; i > 1; i >>= 1)
        leading++;
    for (i = 0; i < leading; i++)
        put_bit(w, 0);
    put_bits(w, code, leading + 1);
}

static void finish_nal(NALWriter *w)
{
    put_bit(w, 1);
    while (w->bits & 7)
        put_bit(w, 0);
}

static void start_nal(NALWriter *w, unsigned type)
{
    memset(w, 0, sizeof(*w));
    put_bit(w, 0);
    put_bits(w, type, 6);
    put_bits(w, 0, 6);
    put_bits(w, 1, 3);
}

static void profile_tier_level(NALWriter *w)
{
    put_bits(w, 0, 2);
    put_bit(w, 0);
    put_bits(w, 1, 5);
    put_bits(w, 0x60000000u, 32);
    put_bit(w, 1);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 1);
    put_bits(w, 0, 32);
    put_bits(w, 0, 12);
    put_bits(w, 120, 8);
}

static s32 parse_written(NALWriter *w, HEVCState *state)
{
    GF_BitStream *bs;
    u8 type = 0, temporal_id = 0, layer_id = 0;
    s32 result;

    if (w->overflow || w->bits < 16)
        return -1;
    bs = gf_bs_new(w->bytes, w->bits / 8, GF_BITSTREAM_READ);
    if (!bs)
        return -1;
    result = gf_hevc_parse_nalu_bs(bs, state, &type, &temporal_id,
                                   &layer_id);
    gf_bs_del(bs);
    return result;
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
    profile_tier_level(w);
    put_bit(w, 0);
    put_ue(w, 4);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    finish_nal(w);
}

static unsigned fuzz_bit(const uint8_t *data, size_t size, size_t index)
{
    size_t byte = 32 + index / 8;
    return (data[byte % size] >> (index & 7)) & 1u;
}

static void make_sps(NALWriter *w, const uint8_t *data, size_t size,
                     unsigned negative, unsigned positive)
{
    unsigned i;

    start_nal(w, 33);
    put_bits(w, 0, 4);
    put_bits(w, 0, 3);
    put_bit(w, 1);
    profile_tier_level(w);
    put_ue(w, 0);
    put_ue(w, 1);
    put_ue(w, 64);
    put_ue(w, 64);
    put_bit(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 4);
    put_bit(w, 0);
    put_ue(w, 4);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);

    /* One explicit SPS RPS supplies the prior set for slice inter-RPS
       prediction. Neither count is reduced to a fixed-array limit. */
    put_ue(w, 1);
    put_ue(w, negative);
    put_ue(w, positive);
    for (i = 0; i < negative + positive; i++) {
        put_ue(w, data[(26 + (size_t)i) % size]);
        put_bit(w, i == 0 ? 1 : fuzz_bit(data, size, i));
    }

    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    finish_nal(w);
}

static void make_pps(NALWriter *w)
{
    start_nal(w, 34);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bits(w, 0, 3);
    put_bit(w, 0);
    put_bit(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    put_ue(w, 0);
    put_bit(w, 0);
    put_bit(w, 0);
    finish_nal(w);
}

static void make_b_slice(NALWriter *w, const uint8_t *data, size_t size,
                         unsigned negative, unsigned positive)
{
    unsigned i, flags = negative + positive + 1;

    start_nal(w, 1);             /* TRAIL_R */
    put_bit(w, 1);               /* first_slice_segment_in_pic_flag */
    put_ue(w, 0);                /* PPS 0 */
    put_ue(w, 0);                /* B slice */
    put_bits(w, 1, 8);           /* slice_pic_order_cnt_lsb */

    put_bit(w, 0);               /* RPS is specified in this slice */
    put_bit(w, 1);               /* inter_ref_pic_set_prediction_flag */
    put_bit(w, data[24 % size] & 1u);
    put_ue(w, data[25 % size]);
    for (i = 0; i < flags; i++) {
        unsigned used = i == 0 ? 1 : fuzz_bit(data, size, 128 + i);
        put_bit(w, used);
        if (!used)
            put_bit(w, fuzz_bit(data, size, 640 + i));
    }

    put_bit(w, 0);               /* num_ref_idx_active_override_flag */
    put_bit(w, 0);               /* mvd_l1_zero_flag */
    put_ue(w, 0);                /* five_minus_max_num_merge_cand */
    put_ue(w, 0);                /* slice_qp_delta = 0 */
    finish_nal(w);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256];
    FILE *fp;
    GF_Err error;
    GF_FilterSession *fs;
    HEVCState *state;
    NALWriter *w;

    if (size < 33 || size > 1024 * 1024)
        return 0;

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
        (void)gf_fs_load_source(fs, filename, NULL, NULL, &error);
        (void)gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &error);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    state = (HEVCState *)calloc(1, sizeof(*state));
    w = (NALWriter *)malloc(sizeof(*w));
    if (!state || !w) {
        free(w);
        free(state);
        return 0;
    }

    make_vps(w);
    if (parse_written(w, state) < 0)
        goto done;

    make_sps(w, data, size, data[20], data[21]);
    if (parse_written(w, state) < 0)
        goto done;

    make_pps(w);
    if (parse_written(w, state) < 0)
        goto done;

    state->full_slice_header_parse = GF_TRUE;
    make_b_slice(w, data, size, data[20], data[21]);
    (void)parse_written(w, state);

done:
    free(w);
    free(state);
    return 0;
}