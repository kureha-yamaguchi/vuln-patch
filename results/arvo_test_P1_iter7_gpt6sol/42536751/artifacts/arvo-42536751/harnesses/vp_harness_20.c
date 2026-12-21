#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[4096];
    size_t bits;
} Bits;

typedef struct {
    uint8_t bytes[16384];
    size_t used;
    int failed;
} BoxFile;

static void bit(Bits *b, unsigned value)
{
    size_t byte = b->bits / 8;
    if (byte >= sizeof(b->bytes)) return;
    if (value) b->bytes[byte] |= (uint8_t)(0x80u >> (b->bits & 7));
    b->bits++;
}

static void bits(Bits *b, uint64_t value, unsigned count)
{
    while (count) {
        count--;
        bit(b, (unsigned)((value >> count) & 1));
    }
}

static void ue(Bits *b, unsigned value)
{
    uint64_t code = (uint64_t)value + 1;
    unsigned width = 0, i;
    for (uint64_t n = code; n; n >>= 1) width++;
    for (i = 1; i < width; i++) bit(b, 0);
    bits(b, code, width);
}

static void trailing(Bits *b)
{
    bit(b, 1);
    while (b->bits & 7) bit(b, 0);
}

static void profile_tier_level(Bits *b)
{
    bits(b, 0, 2);          /* general_profile_space */
    bit(b, 0);              /* general_tier_flag */
    bits(b, 1, 5);          /* Main profile */
    bits(b, 0x60000000u, 32);
    bits(b, 0, 48);
    bits(b, 120, 8);
}

static size_t make_vps(uint8_t *out)
{
    Bits b = {{0}, 0};
    bits(&b, 0x4001, 16);
    bits(&b, 0, 4);
    bit(&b, 1);
    bit(&b, 1);
    bits(&b, 0, 6);
    bits(&b, 0, 3);
    bit(&b, 1);
    bits(&b, 0xffff, 16);
    profile_tier_level(&b);
    bit(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 0);
    bits(&b, 0, 6);
    ue(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    trailing(&b);
    memcpy(out, b.bytes, b.bits / 8);
    return b.bits / 8;
}

static size_t make_sps(uint8_t *out)
{
    Bits b = {{0}, 0};
    bits(&b, 0x4201, 16);
    bits(&b, 0, 4);
    bits(&b, 0, 3);
    bit(&b, 1);
    profile_tier_level(&b);
    ue(&b, 0);              /* SPS ID */
    ue(&b, 1);              /* chroma_format_idc */
    ue(&b, 64);             /* width */
    ue(&b, 64);             /* height */
    bit(&b, 0);             /* conformance_window_flag */
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 4);              /* eight-bit POC LSB */
    bit(&b, 0);             /* sub_layer_ordering_info_present_flag */
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 0);
    bit(&b, 0);             /* scaling_list_enabled_flag */
    bit(&b, 0);             /* amp_enabled_flag */
    bit(&b, 0);             /* sample_adaptive_offset_enabled_flag */
    bit(&b, 0);             /* pcm_enabled_flag */
    ue(&b, 0);              /* RPS is supplied by the slice */
    bit(&b, 0);             /* long_term_ref_pics_present_flag */
    bit(&b, 0);             /* sps_temporal_mvp_enabled_flag */
    bit(&b, 0);             /* strong_intra_smoothing_enabled_flag */
    bit(&b, 0);             /* vui_parameters_present_flag */
    bit(&b, 0);             /* sps_extension_present_flag */
    trailing(&b);
    memcpy(out, b.bytes, b.bits / 8);
    return b.bits / 8;
}

static size_t make_pps(uint8_t *out)
{
    Bits b = {{0}, 0};
    bits(&b, 0x4401, 16);
    ue(&b, 0);              /* PPS ID */
    ue(&b, 0);              /* SPS ID */
    bit(&b, 0);             /* dependent slices */
    bit(&b, 0);             /* output flag */
    bits(&b, 0, 3);         /* extra slice-header bits */
    bit(&b, 0);             /* sign-data hiding */
    bit(&b, 0);             /* cabac_init_present */
    ue(&b, 0);              /* default L0 references minus one */
    ue(&b, 0);              /* default L1 references minus one */
    ue(&b, 0);              /* init_qp_minus26, signed zero */
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    ue(&b, 0);              /* cb_qp_offset, signed zero */
    ue(&b, 0);              /* cr_qp_offset, signed zero */
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);             /* tiles */
    bit(&b, 0);             /* entropy coding sync */
    bit(&b, 1);             /* loop filter across slices */
    bit(&b, 0);             /* deblocking filter control */
    bit(&b, 0);             /* PPS scaling list */
    bit(&b, 0);             /* reference-list modification */
    ue(&b, 0);
    bit(&b, 0);             /* slice-header extension */
    bit(&b, 0);             /* PPS extension */
    trailing(&b);
    memcpy(out, b.bytes, b.bits / 8);
    return b.bits / 8;
}

/* Convert the generated slice RBSP to a length-prefixed-sample-safe NAL. */
static size_t make_slice(uint8_t *out, const uint8_t *data, size_t size)
{
    Bits b = {{0}, 0};
    size_t i, n = 0;
    unsigned zeros = 0;
    unsigned negative = data[0];
    unsigned positive = data[1];

    bits(&b, 0x0201, 16);   /* TRAIL_R, temporal_id_plus1 = 1 */
    bit(&b, 1);             /* first_slice_segment_in_pic_flag */
    ue(&b, 0);              /* PPS ID */
    ue(&b, 1);              /* P slice */
    bits(&b, size > 2 ? data[2] : 0, 8);
    /*
     * No RPS is defined by the SPS. Preserve the entire range of both
     * input-controlled counts, including values larger than fixed RPS arrays.
     */
    ue(&b, negative);
    ue(&b, positive);
    for (i = 0; i < negative; i++) {
        ue(&b, size > 3 ? (data[3 + i % (size - 3)] & 3) : 0);
        bit(&b, 1);
    }
    for (i = 0; i < positive; i++) {
        ue(&b, size > 3 ? (data[3 + (negative + i) % (size - 3)] & 3) : 0);
        bit(&b, 1);
    }
    bit(&b, 0);             /* num_ref_idx_active_override_flag */
    ue(&b, 0);              /* five_minus_max_num_merge_cand */
    ue(&b, 0);              /* slice_qp_delta, signed zero */
    bit(&b, 1);             /* loop filter across slices */
    trailing(&b);

    for (i = 0; i < b.bits / 8 && n + 2 < 4096; i++) {
        uint8_t c = b.bytes[i];
        if (i >= 2 && zeros == 2 && c <= 3) {
            out[n++] = 3;
            zeros = 0;
        }
        out[n++] = c;
        zeros = c ? 0 : zeros + 1;
    }
    /* Also expose mutations beyond the count and delta fields to the sample. */
    for (i = 4; i < size && i < 516 && n < 4096; i++)
        out[n++] = data[i];
    return n;
}

static void put(BoxFile *f, uint64_t value, unsigned bytes)
{
    unsigned i;
    if (f->failed || f->used + bytes > sizeof(f->bytes)) {
        f->failed = 1;
        return;
    }
    for (i = bytes; i; i--)
        f->bytes[f->used++] = (uint8_t)(value >> (8 * (i - 1)));
}

static void raw(BoxFile *f, const void *p, size_t n)
{
    if (f->failed || n > sizeof(f->bytes) - f->used) {
        f->failed = 1;
        return;
    }
    memcpy(f->bytes + f->used, p, n);
    f->used += n;
}

static size_t box(BoxFile *f, const char *name)
{
    size_t at = f->used;
    put(f, 0, 4);
    raw(f, name, 4);
    return at;
}

static void endbox(BoxFile *f, size_t at)
{
    uint32_t n;
    if (f->failed) return;
    n = (uint32_t)(f->used - at);
    f->bytes[at] = (uint8_t)(n >> 24);
    f->bytes[at + 1] = (uint8_t)(n >> 16);
    f->bytes[at + 2] = (uint8_t)(n >> 8);
    f->bytes[at + 3] = (uint8_t)n;
}

static void zeros(BoxFile *f, size_t count)
{
    while (count--) put(f, 0, 1);
}

static void nal_array(BoxFile *f, unsigned type, const uint8_t *nal, size_t len)
{
    put(f, 0x80 | type, 1);
    put(f, 1, 2);
    put(f, len, 2);
    raw(f, nal, len);
}

static void sample_nal(BoxFile *f, const uint8_t *nal, size_t len)
{
    put(f, len, 4);
    raw(f, nal, len);
}

static void make_mp4(BoxFile *f, const uint8_t *data, size_t size)
{
    uint8_t vps[128], sps[128], pps[128], slice[4096];
    size_t nv = make_vps(vps), ns = make_sps(sps), np = make_pps(pps);
    size_t nl = make_slice(slice, data, size);
    size_t a, b, c, d, e, sample_start, sample_size;

    a = box(f, "ftyp");
    raw(f, "isom", 4);
    put(f, 0x200, 4);
    raw(f, "isomiso6mp41", 12);
    endbox(f, a);

    a = box(f, "mdat");
    sample_start = f->used;
    sample_nal(f, vps, nv);
    sample_nal(f, sps, ns);
    sample_nal(f, pps, np);
    sample_nal(f, slice, nl);
    sample_size = f->used - sample_start;
    endbox(f, a);

    a = box(f, "moov");
    b = box(f, "mvhd");
    put(f, 0, 4); zeros(f, 8);
    put(f, 1000, 4); put(f, 1000, 4);
    put(f, 0x00010000, 4); put(f, 0x0100, 2);
    zeros(f, 10);
    put(f, 0x00010000, 4); zeros(f, 4); zeros(f, 4);
    zeros(f, 4); put(f, 0x00010000, 4); zeros(f, 4);
    zeros(f, 4); zeros(f, 4); put(f, 0x40000000, 4);
    zeros(f, 24); put(f, 2, 4);
    endbox(f, b);

    b = box(f, "trak");
    c = box(f, "tkhd");
    put(f, 7, 4); zeros(f, 8);
    put(f, 1, 4); zeros(f, 4); put(f, 1000, 4);
    zeros(f, 8); zeros(f, 4); zeros(f, 2);
    zeros(f, 2);
    put(f, 0x00010000, 4); zeros(f, 8);
    zeros(f, 4); put(f, 0x00010000, 4); zeros(f, 4);
    zeros(f, 8); put(f, 0x40000000, 4);
    put(f, 64u << 16, 4); put(f, 64u << 16, 4);
    endbox(f, c);

    c = box(f, "mdia");
    d = box(f, "mdhd");
    put(f, 0, 4); zeros(f, 8);
    put(f, 90000, 4); put(f, 3000, 4);
    put(f, 0x55c4, 2); put(f, 0, 2);
    endbox(f, d);
    d = box(f, "hdlr");
    put(f, 0, 4); put(f, 0, 4);
    raw(f, "vide", 4); zeros(f, 12);
    raw(f, "Video", 6);
    endbox(f, d);

    d = box(f, "minf");
    e = box(f, "vmhd");
    put(f, 1, 4); zeros(f, 8);
    endbox(f, e);
    e = box(f, "dinf");
    {
        size_t dref = box(f, "dref");
        size_t url;
        put(f, 0, 4); put(f, 1, 4);
        url = box(f, "url ");
        put(f, 1, 4);
        endbox(f, url);
        endbox(f, dref);
    }
    endbox(f, e);

    e = box(f, "stbl");
    {
        size_t stsd = box(f, "stsd");
        size_t entry, hvcc, t;
        put(f, 0, 4); put(f, 1, 4);
        entry = box(f, "hvc1");
        zeros(f, 6); put(f, 1, 2);
        zeros(f, 16);
        put(f, 64, 2); put(f, 64, 2);
        put(f, 0x00480000, 4); put(f, 0x00480000, 4);
        zeros(f, 4); put(f, 1, 2);
        zeros(f, 32); put(f, 0x18, 2); put(f, 0xffff, 2);

        hvcc = box(f, "hvcC");
        put(f, 1, 1); put(f, 1, 1);
        put(f, 0x60000000u, 4);
        zeros(f, 6); put(f, 120, 1);
        put(f, 0xf000, 2); put(f, 0xfc, 1);
        put(f, 0xfd, 1); put(f, 0xf8, 1); put(f, 0xf8, 1);
        put(f, 0, 2); put(f, 0x0f, 1); put(f, 3, 1);
        nal_array(f, 32, vps, nv);
        nal_array(f, 33, sps, ns);
        nal_array(f, 34, pps, np);
        endbox(f, hvcc);
        endbox(f, entry);
        endbox(f, stsd);

        t = box(f, "stts");
        put(f, 0, 4); put(f, 1, 4);
        put(f, 1, 4); put(f, 3000, 4);
        endbox(f, t);
        t = box(f, "stsc");
        put(f, 0, 4); put(f, 1, 4);
        put(f, 1, 4); put(f, 1, 4); put(f, 1, 4);
        endbox(f, t);
        t = box(f, "stsz");
        put(f, 0, 4); put(f, 0, 4);
        put(f, 1, 4); put(f, sample_size, 4);
        endbox(f, t);
        t = box(f, "stco");
        put(f, 0, 4); put(f, 1, 4);
        put(f, sample_start, 4);
        endbox(f, t);
    }
    endbox(f, e);
    endbox(f, d);
    endbox(f, c);
    endbox(f, b);
    endbox(f, a);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char crypt_xml[] =
        "<?xml version=\"1.0\"?>\n"
        "<GPACDRM type=\"CENC AES-CTR\">\n"
        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
        "first_IV=\"0x0000000000000000\" "
        "KID=\"0x00112233445566778899AABBCCDDEEFF\" "
        "key=\"0x00112233445566778899AABBCCDDEEFF\"/>\n"
        "</GPACDRM>\n";
    BoxFile *mp4;
    char variant[256], config[256], original[256], cenc_filter[512];
    FILE *fp;
    GF_Err err;
    GF_FilterSession *fs;

    if (size < 4 || size > 8192) return 0;
    mp4 = (BoxFile *)calloc(1, sizeof(*mp4));
    if (!mp4) return 0;
    make_mp4(mp4, data, size);

    sprintf(variant, "/tmp/libfuzzer.%d.cenc.mp4", getpid());
    sprintf(config, "/tmp/libfuzzer.%d.cenc.xml", getpid());
    sprintf(original, "/tmp/libfuzzer.%d", getpid());
    snprintf(cenc_filter, sizeof(cenc_filter), "cenc:cfile=%s", config);

    if (!mp4->failed) {
        fp = fopen(config, "wb");
        if (fp) {
            fwrite(crypt_xml, 1, sizeof(crypt_xml) - 1, fp);
            fclose(fp);

            fp = fopen(variant, "wb");
            if (fp) {
                fwrite(mp4->bytes, 1, mp4->used, fp);
                fclose(fp);

                /*
                 * Encrypt the HEVC track before inspecting its output. CENC
                 * must calculate clear NAL-header bytes from this sample;
                 * the source is not the original inspect/analyze call path.
                 */
                fs = gf_fs_new_defaults(0);
                if (fs) {
                    GF_Filter *src = gf_fs_load_source(fs, variant, NULL, NULL, &err);
                    GF_Filter *enc = gf_fs_load_filter(fs, cenc_filter, &err);
                    GF_Filter *sink = gf_fs_load_filter(fs, "inspect", &err);
                    if (src && enc && sink) gf_fs_run(fs);
                    gf_fs_del(fs);
                }
            }
        }
    }
    free(mp4);
    unlink(variant);
    unlink(config);

    /*
     * Preserve the reference target's exact bytes-to-source mapping. On the
     * vulnerable build this remains an anchor after the CENC route has run.
     */
    fp = fopen(original, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Filter *src = gf_fs_load_source(fs, original, NULL, NULL, &err);
        GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &err);
        if (src && insp) gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(original);
    return 0;
}