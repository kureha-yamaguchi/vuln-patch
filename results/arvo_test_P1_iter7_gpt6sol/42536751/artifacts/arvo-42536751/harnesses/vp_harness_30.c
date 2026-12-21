#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[65536];
    size_t len;
    int bad;
} MP4Buf;

typedef struct {
    uint8_t bytes[8192];
    size_t bits;
    int bad;
} NALBits;

static void mp4_byte(MP4Buf *b, unsigned v)
{
    if (b->len >= sizeof(b->bytes)) {
        b->bad = 1;
        return;
    }
    b->bytes[b->len++] = (uint8_t)v;
}

static void mp4_u16(MP4Buf *b, unsigned v)
{
    mp4_byte(b, v >> 8);
    mp4_byte(b, v);
}

static void mp4_u32(MP4Buf *b, uint32_t v)
{
    mp4_byte(b, v >> 24);
    mp4_byte(b, v >> 16);
    mp4_byte(b, v >> 8);
    mp4_byte(b, v);
}

static void mp4_bytes(MP4Buf *b, const void *p, size_t n)
{
    const uint8_t *s = (const uint8_t *)p;
    size_t i;
    for (i = 0; i < n; ++i) mp4_byte(b, s[i]);
}

static void mp4_zero(MP4Buf *b, size_t n)
{
    while (n--) mp4_byte(b, 0);
}

static size_t mp4_box(MP4Buf *b, const char name[4])
{
    size_t at = b->len;
    mp4_u32(b, 0);
    mp4_bytes(b, name, 4);
    return at;
}

static void mp4_patch32(MP4Buf *b, size_t at, uint32_t v)
{
    if (at > b->len || b->len - at < 4) {
        b->bad = 1;
        return;
    }
    b->bytes[at] = (uint8_t)(v >> 24);
    b->bytes[at + 1] = (uint8_t)(v >> 16);
    b->bytes[at + 2] = (uint8_t)(v >> 8);
    b->bytes[at + 3] = (uint8_t)v;
}

static void mp4_end(MP4Buf *b, size_t at)
{
    if (b->len < at || b->len - at > UINT32_MAX) {
        b->bad = 1;
        return;
    }
    mp4_patch32(b, at, (uint32_t)(b->len - at));
}

static void nal_begin(NALBits *n, unsigned type)
{
    memset(n, 0, sizeof(*n));
    n->bytes[0] = (uint8_t)(type << 1);
    n->bytes[1] = 1;
    n->bits = 16;
}

static void nal_put(NALBits *n, unsigned count, uint64_t value)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t byte_at = n->bits / 8;
        if (byte_at >= sizeof(n->bytes)) {
            n->bad = 1;
            return;
        }
        if ((value >> (i - 1)) & 1)
            n->bytes[byte_at] |= (uint8_t)(0x80u >> (n->bits & 7));
        ++n->bits;
    }
}

static void nal_ue(NALBits *n, unsigned value)
{
    uint64_t code = (uint64_t)value + 1;
    unsigned width = 0, i;
    for (i = 0; i < 32 && (code >> i); ++i) width = i + 1;
    nal_put(n, width - 1, 0);
    nal_put(n, width, code);
}

static void nal_trailing(NALBits *n)
{
    nal_put(n, 1, 1);
    while (n->bits & 7) nal_put(n, 1, 0);
}

/* Convert the generated RBSP to an HEVC NAL, including prevention bytes. */
static size_t nal_finish(NALBits *n, uint8_t *out, size_t capacity)
{
    size_t i, used = 0;
    unsigned zeros = 0;
    if (n->bad) return 0;
    for (i = 0; i < n->bits / 8; ++i) {
        uint8_t c = n->bytes[i];
        if (i >= 2 && zeros >= 2 && c <= 3) {
            if (used >= capacity) return 0;
            out[used++] = 3;
            zeros = 0;
        }
        if (used >= capacity) return 0;
        out[used++] = c;
        zeros = c ? 0 : zeros + 1;
    }
    return used;
}

static void nal_profile(NALBits *n)
{
    nal_put(n, 2, 0);            /* profile_space */
    nal_put(n, 1, 0);            /* tier */
    nal_put(n, 5, 1);            /* Main profile */
    nal_put(n, 32, UINT32_C(0x80000000));
    nal_put(n, 1, 1);            /* progressive */
    nal_put(n, 1, 0);
    nal_put(n, 1, 0);
    nal_put(n, 1, 1);            /* frame_only */
    nal_put(n, 44, 0);
    nal_put(n, 8, 120);          /* level */
}

static size_t make_vps(uint8_t *out, size_t capacity)
{
    NALBits n;
    nal_begin(&n, 32);
    nal_put(&n, 4, 0);
    nal_put(&n, 1, 1);
    nal_put(&n, 1, 1);
    nal_put(&n, 6, 0);
    nal_put(&n, 3, 0);
    nal_put(&n, 1, 1);
    nal_put(&n, 16, 0xffff);
    nal_profile(&n);
    nal_put(&n, 1, 0);
    nal_ue(&n, 4);
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_put(&n, 6, 0);
    nal_ue(&n, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_trailing(&n);
    return nal_finish(&n, out, capacity);
}

static size_t make_sps(uint8_t *out, size_t capacity)
{
    NALBits n;
    nal_begin(&n, 33);
    nal_put(&n, 4, 0);
    nal_put(&n, 3, 0);
    nal_put(&n, 1, 1);
    nal_profile(&n);
    nal_ue(&n, 0);               /* SPS ID */
    nal_ue(&n, 1);               /* 4:2:0 */
    nal_ue(&n, 64);
    nal_ue(&n, 64);
    nal_put(&n, 1, 0);            /* conformance window */
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_ue(&n, 4);               /* eight POC LSB bits */
    nal_put(&n, 1, 0);            /* sub-layer ordering */
    nal_ue(&n, 4);
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_ue(&n, 3);
    nal_ue(&n, 0);
    nal_ue(&n, 3);
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_put(&n, 1, 0);            /* scaling lists */
    nal_put(&n, 1, 0);            /* AMP */
    nal_put(&n, 1, 0);            /* SAO */
    nal_put(&n, 1, 0);            /* PCM */
    nal_ue(&n, 0);               /* RPS is supplied by the slice */
    nal_put(&n, 1, 0);            /* long-term references */
    nal_put(&n, 1, 0);            /* temporal MVP */
    nal_put(&n, 1, 0);            /* strong intra smoothing */
    nal_put(&n, 1, 0);            /* VUI */
    nal_put(&n, 1, 0);            /* SPS extensions */
    nal_trailing(&n);
    return nal_finish(&n, out, capacity);
}

static size_t make_pps(uint8_t *out, size_t capacity)
{
    NALBits n;
    nal_begin(&n, 34);
    nal_ue(&n, 0);               /* PPS ID */
    nal_ue(&n, 0);               /* SPS ID */
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 3, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_ue(&n, 0);
    nal_ue(&n, 0);
    nal_ue(&n, 0);               /* signed zero */
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_ue(&n, 0);               /* chroma QP offsets: zero */
    nal_ue(&n, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 0);
    nal_put(&n, 1, 1);            /* loop filtering across slices */
    nal_put(&n, 1, 0);            /* deblocking control */
    nal_put(&n, 1, 0);            /* PPS scaling lists */
    nal_put(&n, 1, 0);            /* list modification */
    nal_ue(&n, 0);
    nal_put(&n, 1, 0);            /* slice-header extension */
    nal_put(&n, 1, 0);            /* PPS extension */
    nal_trailing(&n);
    return nal_finish(&n, out, capacity);
}

static size_t make_slice(const uint8_t *data, size_t size,
                         uint8_t *out, size_t capacity)
{
    NALBits n;
    unsigned negative = data[0];
    unsigned positive = data[1];
    unsigned is_b = data[2] & 1;
    unsigned i;
    nal_begin(&n, 1);            /* TRAIL_R */
    nal_put(&n, 1, 1);            /* first slice in picture */
    nal_ue(&n, 0);               /* PPS ID */
    nal_ue(&n, is_b ? 0 : 1);    /* B or P slice */
    nal_put(&n, 8, data[3]);     /* POC LSB */
    nal_put(&n, 1, 0);            /* explicit short-term RPS */

    /* Do not clamp either fuzz-controlled RPS count to the parser's
       fixed-size arrays. The remaining input varies each RPS entry. */
    nal_ue(&n, negative);
    nal_ue(&n, positive);
    for (i = 0; i < negative + positive; ++i) {
        uint8_t control = data[4 + (i % (size - 4))];
        nal_ue(&n, control & 3);
        nal_put(&n, 1, (control >> 2) & 1);
    }

    nal_put(&n, 1, 0);            /* default active reference counts */
    if (is_b) nal_put(&n, 1, 0); /* mvd_l1_zero_flag */
    nal_ue(&n, 0);               /* five_minus_max_num_merge_cand */
    nal_ue(&n, 0);               /* slice_qp_delta, signed zero */
    nal_put(&n, 1, 1);            /* filtering across slices */
    nal_put(&n, 1, 1);            /* byte alignment */
    while (n.bits & 7) nal_put(&n, 1, 0);
    nal_trailing(&n);
    return nal_finish(&n, out, capacity);
}

static void mp4_matrix(MP4Buf *b)
{
    mp4_u32(b, 0x00010000);
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_u32(b, 0x00010000);
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_u32(b, 0x40000000);
}

static void mp4_array(MP4Buf *b, unsigned type,
                      const uint8_t *nal, size_t length)
{
    mp4_byte(b, 0x80 | type);
    mp4_u16(b, 1);
    mp4_u16(b, (unsigned)length);
    mp4_bytes(b, nal, length);
}

static void mp4_sample_nal(MP4Buf *b, const uint8_t *nal, size_t length)
{
    mp4_u32(b, (uint32_t)length);
    mp4_bytes(b, nal, length);
}

static int make_mp4(MP4Buf *b,
                    const uint8_t *vps, size_t nv,
                    const uint8_t *sps, size_t ns,
                    const uint8_t *pps, size_t np,
                    const uint8_t *slice, size_t nl)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, hvc1, hvcc;
    size_t stts, stsc, stsz, stco, stco_offset, mdat;
    uint32_t sample_size;

    memset(b, 0, sizeof(*b));
    if (!nv || !ns || !np || !nl || nv > 65535 || ns > 65535 ||
        np > 65535 || nl > UINT32_MAX - 16 - nv - ns - np)
        return 0;
    sample_size = (uint32_t)(16 + nv + ns + np + nl);

    ftyp = mp4_box(b, "ftyp");
    mp4_bytes(b, "isom", 4);
    mp4_u32(b, 0x200);
    mp4_bytes(b, "isomiso6hvc1", 12);
    mp4_end(b, ftyp);

    moov = mp4_box(b, "moov");
    mvhd = mp4_box(b, "mvhd");
    mp4_u32(b, 0);
    mp4_zero(b, 8);
    mp4_u32(b, 1000);
    mp4_u32(b, 1000);
    mp4_u32(b, 0x00010000);
    mp4_u16(b, 0x0100);
    mp4_zero(b, 10);
    mp4_matrix(b);
    mp4_zero(b, 24);
    mp4_u32(b, 2);
    mp4_end(b, mvhd);

    trak = mp4_box(b, "trak");
    tkhd = mp4_box(b, "tkhd");
    mp4_u32(b, 7);
    mp4_zero(b, 8);
    mp4_u32(b, 1);
    mp4_u32(b, 0);
    mp4_u32(b, 1000);
    mp4_zero(b, 8);
    mp4_zero(b, 8);
    mp4_matrix(b);
    mp4_u32(b, 64 << 16);
    mp4_u32(b, 64 << 16);
    mp4_end(b, tkhd);

    mdia = mp4_box(b, "mdia");
    mdhd = mp4_box(b, "mdhd");
    mp4_u32(b, 0);
    mp4_zero(b, 8);
    mp4_u32(b, 1000);
    mp4_u32(b, 1000);
    mp4_u16(b, 0x55c4);
    mp4_u16(b, 0);
    mp4_end(b, mdhd);

    hdlr = mp4_box(b, "hdlr");
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_bytes(b, "vide", 4);
    mp4_zero(b, 12);
    mp4_bytes(b, "VideoHandler", 13);
    mp4_byte(b, 0);
    mp4_end(b, hdlr);

    minf = mp4_box(b, "minf");
    vmhd = mp4_box(b, "vmhd");
    mp4_u32(b, 1);
    mp4_zero(b, 8);
    mp4_end(b, vmhd);

    dinf = mp4_box(b, "dinf");
    dref = mp4_box(b, "dref");
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    url = mp4_box(b, "url ");
    mp4_u32(b, 1);
    mp4_end(b, url);
    mp4_end(b, dref);
    mp4_end(b, dinf);

    stbl = mp4_box(b, "stbl");
    stsd = mp4_box(b, "stsd");
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    hvc1 = mp4_box(b, "hvc1");
    mp4_zero(b, 6);
    mp4_u16(b, 1);
    mp4_zero(b, 16);
    mp4_u16(b, 64);
    mp4_u16(b, 64);
    mp4_u32(b, 0x00480000);
    mp4_u32(b, 0x00480000);
    mp4_u32(b, 0);
    mp4_u16(b, 1);
    mp4_zero(b, 32);
    mp4_u16(b, 0x18);
    mp4_u16(b, 0xffff);

    hvcc = mp4_box(b, "hvcC");
    mp4_byte(b, 1);
    mp4_byte(b, 1);
    mp4_u32(b, 0x80000000);
    mp4_zero(b, 6);
    mp4_byte(b, 120);
    mp4_u16(b, 0xf000);
    mp4_byte(b, 0xfc);
    mp4_byte(b, 0xfd);
    mp4_byte(b, 0xf8);
    mp4_byte(b, 0xf8);
    mp4_u16(b, 0);
    mp4_byte(b, 0x0f);          /* four-byte NAL lengths */
    mp4_byte(b, 3);
    mp4_array(b, 32, vps, nv);
    mp4_array(b, 33, sps, ns);
    mp4_array(b, 34, pps, np);
    mp4_end(b, hvcc);
    mp4_end(b, hvc1);
    mp4_end(b, stsd);

    stts = mp4_box(b, "stts");
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    mp4_u32(b, 1);
    mp4_u32(b, 1000);
    mp4_end(b, stts);

    stsc = mp4_box(b, "stsc");
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    mp4_u32(b, 1);
    mp4_u32(b, 1);
    mp4_u32(b, 1);
    mp4_end(b, stsc);

    stsz = mp4_box(b, "stsz");
    mp4_u32(b, 0);
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    mp4_u32(b, sample_size);
    mp4_end(b, stsz);

    stco = mp4_box(b, "stco");
    mp4_u32(b, 0);
    mp4_u32(b, 1);
    stco_offset = b->len;
    mp4_u32(b, 0);
    mp4_end(b, stco);

    mp4_end(b, stbl);
    mp4_end(b, minf);
    mp4_end(b, mdia);
    mp4_end(b, trak);
    mp4_end(b, moov);

    mdat = mp4_box(b, "mdat");
    mp4_patch32(b, stco_offset, (uint32_t)b->len);
    mp4_sample_nal(b, vps, nv);
    mp4_sample_nal(b, sps, ns);
    mp4_sample_nal(b, pps, np);
    mp4_sample_nal(b, slice, nl);
    mp4_end(b, mdat);
    return !b->bad;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    uint8_t vps[512], sps[512], pps[512], slice[8192];
    size_t nv, ns, np, nl;
    MP4Buf *mp4;
    char original_path[128], mp4_path[128], drm_path[128], crypt_filter[256];
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;

    if (size < 5 || size > 32768) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    nv = make_vps(vps, sizeof(vps));
    ns = make_sps(sps, sizeof(sps));
    np = make_pps(pps, sizeof(pps));
    nl = make_slice(data, size, slice, sizeof(slice));
    mp4 = (MP4Buf *)malloc(sizeof(*mp4));
    if (!mp4) return 0;

    snprintf(original_path, sizeof(original_path),
             "/tmp/libfuzzer.%d", (int)getpid());
    snprintf(mp4_path, sizeof(mp4_path),
             "/tmp/libfuzzer.cenc.%d.mp4", (int)getpid());
    snprintf(drm_path, sizeof(drm_path),
             "/tmp/libfuzzer.cenc.%d.xml", (int)getpid());

    /* Preserve the reference harness's exact PoC-to-source-file mapping. */
    fp = fopen(original_path, "wb");
    if (!fp) {
        free(mp4);
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* Exercise HEVC clear-byte calculation through the encryption filter
       before the anchored inspect graph can encounter the original PoC. */
    if (make_mp4(mp4, vps, nv, sps, ns, pps, np, slice, nl)) {
        fp = fopen(mp4_path, "wb");
        if (fp) {
            int wrote_mp4 = fwrite(mp4->bytes, 1, mp4->len, fp) == mp4->len;
            fclose(fp);
            if (wrote_mp4) {
                fp = fopen(drm_path, "wb");
                if (fp) {
                    fputs("<?xml version=\"1.0\"?>\n"
                          "<GPACDRM type=\"CENC AES-CTR\">\n"
                          "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
                          "IV_size=\"8\" first_IV=\"0x0000000000000000\" "
                          "saiSavedBox=\"senc\" "
                          "KID=\"0x00112233445566778899aabbccddeeff\" "
                          "key=\"0x00112233445566778899aabbccddeeff\"/>\n"
                          "</GPACDRM>\n", fp);
                    fclose(fp);

                    snprintf(crypt_filter, sizeof(crypt_filter),
                             "cecrypt:cfile=%s", drm_path);
                    fs = gf_fs_new_defaults(0);
                    if (fs) {
                        gf_fs_load_source(fs, mp4_path, NULL, NULL, &e);
                        gf_fs_load_filter(fs, crypt_filter, &e);
                        gf_fs_load_filter(fs, "inspect:deep", &e);
                        gf_fs_run(fs);
                        gf_fs_del(fs);
                    }
                }
            }
        }
    }

    /* On builds where the original crash is fixed, retain the PoC anchor
       alongside the independently constructed CENC route. */
    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, original_path, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(drm_path);
    unlink(mp4_path);
    unlink(original_path);
    free(mp4);
    return 0;
}