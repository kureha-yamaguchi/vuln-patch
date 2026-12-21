#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

typedef struct {
    uint8_t bytes[16384];
    size_t bits;
    int failed;
} BitWriter;

static void bw_bits(BitWriter *w, uint32_t value, unsigned count)
{
    unsigned i;
    if (count > 32 || w->bits + count > sizeof(w->bytes) * 8) {
        w->failed = 1;
        return;
    }
    for (i = count; i; --i) {
        size_t bit = w->bits++;
        if ((value >> (i - 1)) & 1)
            w->bytes[bit / 8] |= (uint8_t)(0x80u >> (bit % 8));
    }
}

static void bw_ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1) ++width;
    bw_bits(w, 0, width - 1);
    bw_bits(w, code, width);
}

static void bw_trailing(BitWriter *w)
{
    bw_bits(w, 1, 1);
    while (w->bits & 7) bw_bits(w, 0, 1);
}

static size_t bw_size(const BitWriter *w)
{
    return w->failed ? 0 : (w->bits + 7) / 8;
}

static void profile_tier_level(BitWriter *w)
{
    bw_bits(w, 1, 8);           /* Main profile */
    bw_bits(w, 0x60000000, 32);
    bw_bits(w, 0, 32);
    bw_bits(w, 0, 16);
    bw_bits(w, 120, 8);
}

static size_t make_vps(BitWriter *w)
{
    bw_bits(w, 0x4001, 16);
    bw_bits(w, 0, 4);
    bw_bits(w, 1, 1);
    bw_bits(w, 1, 1);
    bw_bits(w, 0, 6);
    bw_bits(w, 0, 3);
    bw_bits(w, 1, 1);
    bw_bits(w, 0xffff, 16);
    profile_tier_level(w);
    bw_bits(w, 0, 1);
    bw_ue(w, 4);
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_bits(w, 0, 6);
    bw_ue(w, 0);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_trailing(w);
    return bw_size(w);
}

static size_t make_sps(BitWriter *w)
{
    bw_bits(w, 0x4201, 16);
    bw_bits(w, 0, 4);
    bw_bits(w, 0, 3);
    bw_bits(w, 1, 1);
    profile_tier_level(w);
    bw_ue(w, 0);                /* sps_seq_parameter_set_id */
    bw_ue(w, 1);                /* chroma_format_idc */
    bw_ue(w, 64);
    bw_ue(w, 64);
    bw_bits(w, 0, 1);           /* conformance_window_flag */
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_ue(w, 4);                /* eight POC-LSB bits */
    bw_bits(w, 0, 1);           /* sub-layer ordering */
    bw_ue(w, 4);
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_ue(w, 3);
    bw_ue(w, 0);
    bw_ue(w, 3);
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_bits(w, 0, 1);           /* scaling list */
    bw_bits(w, 1, 1);           /* AMP */
    bw_bits(w, 0, 1);           /* SAO */
    bw_bits(w, 0, 1);           /* PCM */
    bw_ue(w, 0);                /* RPS is supplied by the slice */
    bw_bits(w, 0, 1);           /* long-term references */
    bw_bits(w, 0, 1);           /* temporal MVP */
    bw_bits(w, 1, 1);           /* strong intra smoothing */
    bw_bits(w, 0, 1);           /* VUI */
    bw_bits(w, 0, 1);           /* SPS extensions */
    bw_trailing(w);
    return bw_size(w);
}

static size_t make_pps(BitWriter *w)
{
    bw_bits(w, 0x4401, 16);
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_bits(w, 0, 1);           /* dependent slices */
    bw_bits(w, 0, 1);           /* output flag */
    bw_bits(w, 0, 3);           /* extra slice-header bits */
    bw_bits(w, 0, 1);           /* sign hiding */
    bw_bits(w, 0, 1);           /* CABAC init */
    bw_ue(w, 0);
    bw_ue(w, 0);
    bw_ue(w, 0);                /* signed init_qp_minus26 = 0 */
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_ue(w, 0);                /* signed chroma QP offsets = 0 */
    bw_ue(w, 0);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);
    bw_bits(w, 0, 1);           /* tiles */
    bw_bits(w, 0, 1);           /* entropy coding sync */
    bw_bits(w, 1, 1);           /* loop filter across slices */
    bw_bits(w, 0, 1);           /* deblocking control */
    bw_bits(w, 0, 1);           /* PPS scaling list */
    bw_bits(w, 0, 1);           /* list modification */
    bw_ue(w, 0);
    bw_bits(w, 0, 1);           /* slice-header extension */
    bw_bits(w, 0, 1);           /* PPS extensions */
    bw_trailing(w);
    return bw_size(w);
}

static size_t make_slice(BitWriter *w, const uint8_t *data, size_t size)
{
    unsigned i;
    uint8_t negative = data[0];
    uint8_t positive = data[1];

    bw_bits(w, 0x0201, 16);     /* TRAIL_R, temporal_id_plus1 = 1 */
    bw_bits(w, 1, 1);           /* first slice in picture */
    bw_ue(w, 0);                /* PPS */
    bw_ue(w, 1);                /* P slice */
    bw_bits(w, size > 2 ? data[2] : 0, 8);
    bw_bits(w, 0, 1);           /* explicit short-term RPS */
    bw_ue(w, negative);         /* deliberately NOT limited to RPS capacity */
    bw_ue(w, positive);
    for (i = 0; i < negative; ++i) {
        bw_ue(w, 0);
        bw_bits(w, 1, 1);
    }
    for (i = 0; i < positive; ++i) {
        bw_ue(w, 0);
        bw_bits(w, 1, 1);
    }
    bw_bits(w, 0, 1);           /* default reference-index counts */
    bw_ue(w, 0);                /* five_minus_max_num_merge_cand */
    bw_ue(w, 0);                /* signed slice_qp_delta = 0 */
    bw_bits(w, 1, 1);           /* loop filter across slices */
    bw_trailing(w);

    /* Retain mutations beyond the carved RPS fields in the sample. */
    for (i = 3; i < size && !w->failed; ++i)
        bw_bits(w, data[i], 8);
    return bw_size(w);
}

typedef struct {
    uint8_t bytes[32768];
    size_t used;
    int failed;
} MP4Writer;

static void m_bytes(MP4Writer *m, const void *src, size_t count)
{
    if (m->failed || count > sizeof(m->bytes) - m->used) {
        m->failed = 1;
        return;
    }
    memcpy(m->bytes + m->used, src, count);
    m->used += count;
}

static void m8(MP4Writer *m, uint8_t v) { m_bytes(m, &v, 1); }

static void m16(MP4Writer *m, uint16_t v)
{
    m8(m, (uint8_t)(v >> 8));
    m8(m, (uint8_t)v);
}

static void m32(MP4Writer *m, uint32_t v)
{
    m8(m, (uint8_t)(v >> 24));
    m8(m, (uint8_t)(v >> 16));
    m8(m, (uint8_t)(v >> 8));
    m8(m, (uint8_t)v);
}

static void m_zero(MP4Writer *m, unsigned count)
{
    while (count--) m8(m, 0);
}

static size_t m_box(MP4Writer *m, const char *type)
{
    size_t start = m->used;
    m32(m, 0);
    m_bytes(m, type, 4);
    return start;
}

static void m_patch32(MP4Writer *m, size_t offset, uint32_t v)
{
    if (m->failed || offset > m->used || m->used - offset < 4) {
        m->failed = 1;
        return;
    }
    m->bytes[offset] = (uint8_t)(v >> 24);
    m->bytes[offset + 1] = (uint8_t)(v >> 16);
    m->bytes[offset + 2] = (uint8_t)(v >> 8);
    m->bytes[offset + 3] = (uint8_t)v;
}

static void m_end(MP4Writer *m, size_t start)
{
    if (m->used < start || m->used - start > UINT32_MAX) {
        m->failed = 1;
        return;
    }
    m_patch32(m, start, (uint32_t)(m->used - start));
}

static void m_matrix(MP4Writer *m)
{
    static const uint32_t matrix[9] = {
        0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000
    };
    unsigned i;
    for (i = 0; i < 9; ++i) m32(m, matrix[i]);
}

static void m_hvcc_array(MP4Writer *m, uint8_t type,
                         const uint8_t *nal, size_t length)
{
    m8(m, (uint8_t)(0x80 | type));
    m16(m, 1);
    m16(m, (uint16_t)length);
    m_bytes(m, nal, length);
}

static void m_sample_nal(MP4Writer *m, const uint8_t *nal, size_t length)
{
    m32(m, (uint32_t)length);
    m_bytes(m, nal, length);
}

static size_t make_mp4(MP4Writer *m,
                       const uint8_t *vps, size_t nv,
                       const uint8_t *sps, size_t ns,
                       const uint8_t *pps, size_t np,
                       const uint8_t *slice, size_t nl)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, hvc1, hvcc;
    size_t stts, stsc, stsz, stco, stco_offset, mdat;
    uint32_t sample_size = (uint32_t)(16 + nv + ns + np + nl);

    ftyp = m_box(m, "ftyp");
    m_bytes(m, "iso6", 4);
    m32(m, 1);
    m_bytes(m, "iso6mp41", 8);
    m_end(m, ftyp);

    moov = m_box(m, "moov");
    mvhd = m_box(m, "mvhd");
    m32(m, 0);
    m_zero(m, 8);
    m32(m, 1000);
    m32(m, 1000);
    m32(m, 0x10000);
    m16(m, 0x100);
    m_zero(m, 10);
    m_matrix(m);
    m_zero(m, 24);
    m32(m, 2);
    m_end(m, mvhd);

    trak = m_box(m, "trak");
    tkhd = m_box(m, "tkhd");
    m32(m, 7);
    m_zero(m, 8);
    m32(m, 1);
    m32(m, 0);
    m32(m, 1000);
    m_zero(m, 8);
    m16(m, 0);
    m16(m, 0);
    m16(m, 0);
    m16(m, 0);
    m_matrix(m);
    m32(m, 64u << 16);
    m32(m, 64u << 16);
    m_end(m, tkhd);

    mdia = m_box(m, "mdia");
    mdhd = m_box(m, "mdhd");
    m32(m, 0);
    m_zero(m, 8);
    m32(m, 1000);
    m32(m, 1000);
    m16(m, 0x55c4);
    m16(m, 0);
    m_end(m, mdhd);

    hdlr = m_box(m, "hdlr");
    m32(m, 0);
    m32(m, 0);
    m_bytes(m, "vide", 4);
    m_zero(m, 12);
    m_bytes(m, "Video", 6);
    m_end(m, hdlr);

    minf = m_box(m, "minf");
    vmhd = m_box(m, "vmhd");
    m32(m, 1);
    m_zero(m, 8);
    m_end(m, vmhd);

    dinf = m_box(m, "dinf");
    dref = m_box(m, "dref");
    m32(m, 0);
    m32(m, 1);
    url = m_box(m, "url ");
    m32(m, 1);
    m_end(m, url);
    m_end(m, dref);
    m_end(m, dinf);

    stbl = m_box(m, "stbl");
    stsd = m_box(m, "stsd");
    m32(m, 0);
    m32(m, 1);
    hvc1 = m_box(m, "hvc1");
    m_zero(m, 6);
    m16(m, 1);
    m_zero(m, 16);
    m16(m, 64);
    m16(m, 64);
    m32(m, 0x480000);
    m32(m, 0x480000);
    m32(m, 0);
    m16(m, 1);
    m_zero(m, 32);
    m16(m, 24);
    m16(m, 0xffff);

    hvcc = m_box(m, "hvcC");
    m8(m, 1);
    m8(m, 1);
    m32(m, 0x60000000);
    m_zero(m, 6);
    m8(m, 120);
    m16(m, 0xf000);
    m8(m, 0xfc);
    m8(m, 0xfd);
    m8(m, 0xf8);
    m8(m, 0xf8);
    m16(m, 0);
    m8(m, 0x0f);               /* four-byte NAL length fields */
    m8(m, 3);
    m_hvcc_array(m, 32, vps, nv);
    m_hvcc_array(m, 33, sps, ns);
    m_hvcc_array(m, 34, pps, np);
    m_end(m, hvcc);
    m_end(m, hvc1);
    m_end(m, stsd);

    stts = m_box(m, "stts");
    m32(m, 0); m32(m, 1); m32(m, 1); m32(m, 1000);
    m_end(m, stts);
    stsc = m_box(m, "stsc");
    m32(m, 0); m32(m, 1); m32(m, 1); m32(m, 1); m32(m, 1);
    m_end(m, stsc);
    stsz = m_box(m, "stsz");
    m32(m, 0); m32(m, 0); m32(m, 1); m32(m, sample_size);
    m_end(m, stsz);
    stco = m_box(m, "stco");
    m32(m, 0);
    m32(m, 1);
    stco_offset = m->used;
    m32(m, 0);
    m_end(m, stco);
    m_end(m, stbl);
    m_end(m, minf);
    m_end(m, mdia);
    m_end(m, trak);
    m_end(m, moov);

    mdat = m_box(m, "mdat");
    m_patch32(m, stco_offset, (uint32_t)m->used);
    m_sample_nal(m, vps, nv);
    m_sample_nal(m, sps, ns);
    m_sample_nal(m, pps, np);
    m_sample_nal(m, slice, nl);
    m_end(m, mdat);
    return m->failed ? 0 : m->used;
}

static int write_file(const char *name, const void *bytes, size_t size)
{
    FILE *fp = fopen(name, "wb");
    int ok;
    if (!fp) return 0;
    ok = fwrite(bytes, 1, size, fp) == size;
    if (fclose(fp)) ok = 0;
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char crypt_xml[] =
        "<?xml version=\"1.0\"?>\n"
        "<GPACDRM type=\"CENC AES-CTR\">\n"
        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
        "first_IV=\"0x0000000000000000\" "
        "KID=\"0x000102030405060708090A0B0C0D0E0F\" "
        "key=\"0x000102030405060708090A0B0C0D0E0F\"/>\n"
        "</GPACDRM>\n";
    BitWriter vps = {{0}, 0, 0}, sps = {{0}, 0, 0};
    BitWriter pps = {{0}, 0, 0}, slice = {{0}, 0, 0};
    MP4Writer *mp4;
    size_t nv, ns, np, nl, mp4_size;
    char original[256], container[256], config[256], crypt_filter[512];
    GF_FilterSession *fs;
    GF_Err e;
    int have_original, have_container, have_config;

    if (size < 3 || size > 8192) return 0;

    nv = make_vps(&vps);
    ns = make_sps(&sps);
    np = make_pps(&pps);
    nl = make_slice(&slice, data, size);
    if (!nv || !ns || !np || !nl) return 0;

    mp4 = (MP4Writer *)calloc(1, sizeof(*mp4));
    if (!mp4) return 0;
    mp4_size = make_mp4(mp4, vps.bytes, nv, sps.bytes, ns,
                        pps.bytes, np, slice.bytes, nl);

    snprintf(original, sizeof(original), "/tmp/libfuzzer.%d", getpid());
    snprintf(container, sizeof(container), "/tmp/libfuzzer-cenc.%d.mp4", getpid());
    snprintf(config, sizeof(config), "/tmp/libfuzzer-cenc.%d.xml", getpid());
    snprintf(crypt_filter, sizeof(crypt_filter), "cecrypt:cfile=%s", config);

    /* Preserve the reference harness's exact bytes-to-file mapping. */
    have_original = write_file(original, data, size);
    have_container = mp4_size && write_file(container, mp4->bytes, mp4_size);
    have_config = write_file(config, crypt_xml, sizeof(crypt_xml) - 1);
    free(mp4);

    /* First exercise HEVC sample encryption and CENC clear-byte selection. */
    if (have_container && have_config) {
        fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, container, NULL, NULL, &e);
            gf_fs_load_filter(fs, crypt_filter, &e);
            gf_fs_load_filter(fs, "inspect", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    /*
     * Exercise the reusable bitstream entry point on the same constructed
     * parameter sets and RPS-bearing slice, independently of the file graph.
     * Leave full slice-header parsing to the CENC route above.
     */
    {
        HEVCState *state = (HEVCState *)calloc(1, sizeof(*state));
        GF_BitStream *bs = gf_bs_new(vps.bytes, nv, GF_BITSTREAM_READ);
        u8 nal_type = 0, temporal_id = 0, layer_id = 0;
        if (state && bs) {
            gf_hevc_parse_nalu_bs(bs, state, &nal_type, &temporal_id, &layer_id);
            if (gf_bs_reassign_buffer(bs, sps.bytes, ns) == GF_OK)
                gf_hevc_parse_nalu_bs(bs, state, &nal_type, &temporal_id, &layer_id);
            if (gf_bs_reassign_buffer(bs, pps.bytes, np) == GF_OK)
                gf_hevc_parse_nalu_bs(bs, state, &nal_type, &temporal_id, &layer_id);
            if (gf_bs_reassign_buffer(bs, slice.bytes, nl) == GF_OK)
                gf_hevc_parse_nalu_bs(bs, state, &nal_type, &temporal_id, &layer_id);
        }
        if (bs) gf_bs_del(bs);
        free(state);
    }

    /* Keep the recorded PoC valid as a seed, without transforming its bytes. */
    if (have_original) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, original, NULL, NULL, &e);
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    unlink(config);
    unlink(container);
    unlink(original);
    return 0;
}