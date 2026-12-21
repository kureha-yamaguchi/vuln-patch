#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * The first session encrypts a small HEVC track. cecrypt must inspect each
 * length-prefixed NAL to decide which bytes of the sample remain clear.
 * The second session preserves the reference target's raw-file mapping.
 */

typedef struct {
    uint8_t bytes[8192];
    size_t bits;
    int failed;
} Bits;

typedef struct {
    uint8_t bytes[32768];
    size_t len;
    int failed;
} BoxBuf;

typedef struct {
    uint8_t bytes[8192];
    size_t len;
} NAL;

static void bits_put(Bits *b, uint32_t value, unsigned count)
{
    unsigned i;
    if (b->failed || b->bits + count > sizeof(b->bytes) * 8) {
        b->failed = 1;
        return;
    }
    for (i = count; i; --i) {
        size_t at = b->bits++;
        if ((value >> (i - 1)) & 1)
            b->bytes[at / 8] |= (uint8_t)(1u << (7 - at % 8));
    }
}

static void bits_ue(Bits *b, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned leading = 0;
    uint32_t t = code;
    while (t >>= 1) ++leading;
    bits_put(b, 0, leading);
    bits_put(b, code, leading + 1);
}

static void bits_trailing(Bits *b)
{
    bits_put(b, 1, 1);
    while (b->bits % 8) bits_put(b, 0, 1);
}

/* HEVC profile_tier_level with max_sub_layers_minus1 == 0. */
static void profile(Bits *b)
{
    bits_put(b, 0, 2);
    bits_put(b, 0, 1);
    bits_put(b, 1, 5);
    bits_put(b, 0x60000000u, 32);
    bits_put(b, 1, 1);
    bits_put(b, 0, 1);
    bits_put(b, 0, 1);
    bits_put(b, 1, 1);
    bits_put(b, 0, 32);
    bits_put(b, 0, 12);
    bits_put(b, 120, 8);
}

static int finish_nal(const Bits *b, NAL *nal)
{
    size_t i, out = 0;
    unsigned zeros = 0;
    size_t length = (b->bits + 7) / 8;

    if (b->failed || length < 2) return 0;
    for (i = 0; i < length; ++i) {
        uint8_t v = b->bytes[i];
        if (i >= 2 && zeros >= 2 && v <= 3) {
            if (out >= sizeof(nal->bytes)) return 0;
            nal->bytes[out++] = 3;
            zeros = 0;
        }
        if (out >= sizeof(nal->bytes)) return 0;
        nal->bytes[out++] = v;
        zeros = v == 0 ? zeros + 1 : 0;
    }
    nal->len = out;
    return 1;
}

static int make_vps(NAL *nal)
{
    Bits b = {{0}, 0, 0};
    bits_put(&b, 0x4001, 16);
    bits_put(&b, 0, 4);
    bits_put(&b, 1, 1);
    bits_put(&b, 1, 1);
    bits_put(&b, 0, 6);
    bits_put(&b, 0, 3);
    bits_put(&b, 1, 1);
    bits_put(&b, 0xffff, 16);
    profile(&b);
    bits_put(&b, 1, 1);
    bits_ue(&b, 3);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_put(&b, 0, 6);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_trailing(&b);
    return finish_nal(&b, nal);
}

static int make_sps(NAL *nal)
{
    Bits b = {{0}, 0, 0};
    bits_put(&b, 0x4201, 16);
    bits_put(&b, 0, 4);
    bits_put(&b, 0, 3);
    bits_put(&b, 1, 1);
    profile(&b);
    bits_ue(&b, 0);
    bits_ue(&b, 1);
    bits_ue(&b, 64);
    bits_ue(&b, 64);
    bits_put(&b, 0, 1);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_ue(&b, 4);
    bits_put(&b, 1, 1);
    bits_ue(&b, 3);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_ue(&b, 3);
    bits_ue(&b, 0);
    bits_ue(&b, 3);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_ue(&b, 0); /* RPS is supplied by the slice, not the SPS. */
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 1, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_trailing(&b);
    return finish_nal(&b, nal);
}

static int make_pps(NAL *nal)
{
    Bits b = {{0}, 0, 0};
    bits_put(&b, 0x4401, 16);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 3);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_ue(&b, 0);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_ue(&b, 0);
    bits_put(&b, 0, 1);
    bits_put(&b, 0, 1);
    bits_trailing(&b);
    return finish_nal(&b, nal);
}

static int make_slice(const uint8_t *data, size_t size, NAL *nal)
{
    Bits b = {{0}, 0, 0};
    unsigned negative = data[0], positive = data[1];
    unsigned i, total = negative + positive;
    size_t tail;

    if (!total) return 0;

    bits_put(&b, 0x0201, 16); /* TRAIL_R */
    bits_put(&b, 1, 1);       /* first_slice_segment_in_pic_flag */
    bits_ue(&b, 0);           /* PPS 0 */
    bits_ue(&b, 1);           /* P slice */
    bits_put(&b, data[2], 8);
    bits_put(&b, 0, 1);       /* explicit short-term RPS */
    bits_ue(&b, negative);    /* neither count is clamped */
    bits_ue(&b, positive);
    for (i = 0; i < total; ++i) {
        bits_ue(&b, data[(i + 4) % size] & 3);
        bits_put(&b, i == 0 || (data[(i + 3) % size] & 1), 1);
    }

    bits_put(&b, 0, 1); /* num_ref_idx_active_override_flag */
    bits_ue(&b, 0);     /* five_minus_max_num_merge_cand */
    bits_ue(&b, 0);     /* slice_qp_delta, signed Exp-Golomb zero */
    bits_put(&b, 1, 1);
    while (b.bits % 8) bits_put(&b, 0, 1);

    /* Preserve additional fuzzed bytes as slice data after the header. */
    tail = size < 512 ? size : 512;
    for (i = 0; i < tail; ++i) bits_put(&b, data[i], 8);
    bits_trailing(&b);
    return finish_nal(&b, nal);
}

static void b8(BoxBuf *b, uint8_t v)
{
    if (b->len >= sizeof(b->bytes)) {
        b->failed = 1;
        return;
    }
    b->bytes[b->len++] = v;
}

static void b16(BoxBuf *b, uint32_t v)
{
    b8(b, (uint8_t)(v >> 8));
    b8(b, (uint8_t)v);
}

static void b32(BoxBuf *b, uint32_t v)
{
    b8(b, (uint8_t)(v >> 24));
    b8(b, (uint8_t)(v >> 16));
    b8(b, (uint8_t)(v >> 8));
    b8(b, (uint8_t)v);
}

static void bdata(BoxBuf *b, const void *p, size_t n)
{
    if (b->failed || n > sizeof(b->bytes) - b->len) {
        b->failed = 1;
        return;
    }
    memcpy(b->bytes + b->len, p, n);
    b->len += n;
}

static void patch32(BoxBuf *b, size_t at, uint32_t v)
{
    if (at + 4 > b->len) {
        b->failed = 1;
        return;
    }
    b->bytes[at] = (uint8_t)(v >> 24);
    b->bytes[at + 1] = (uint8_t)(v >> 16);
    b->bytes[at + 2] = (uint8_t)(v >> 8);
    b->bytes[at + 3] = (uint8_t)v;
}

static size_t box(BoxBuf *b, const char *type)
{
    size_t start = b->len;
    b32(b, 0);
    bdata(b, type, 4);
    return start;
}

static void endbox(BoxBuf *b, size_t start)
{
    if (b->len - start > UINT32_MAX) b->failed = 1;
    else patch32(b, start, (uint32_t)(b->len - start));
}

static void matrix(BoxBuf *b)
{
    static const uint32_t m[9] = {
        0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000
    };
    unsigned i;
    for (i = 0; i < 9; ++i) b32(b, m[i]);
}

static void hvcc_array(BoxBuf *b, unsigned type, const NAL *nal)
{
    b8(b, (uint8_t)(0x80 | type));
    b16(b, 1);
    b16(b, (uint32_t)nal->len);
    bdata(b, nal->bytes, nal->len);
}

static void sample_nal(BoxBuf *b, const NAL *nal)
{
    b32(b, (uint32_t)nal->len);
    bdata(b, nal->bytes, nal->len);
}

static int make_mp4(BoxBuf *b, const NAL *vps, const NAL *sps,
                    const NAL *pps, const NAL *slice)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, entry, hvcc;
    size_t stts, stsc, stsz, stco, stss, mdat, chunk_offset;
    unsigned i;
    uint32_t sample_size = (uint32_t)(vps->len + sps->len +
                                      pps->len + slice->len + 16);

    ftyp = box(b, "ftyp");
    bdata(b, "isom", 4);
    b32(b, 512);
    bdata(b, "isomiso6mp41hev1", 16);
    endbox(b, ftyp);

    moov = box(b, "moov");
    mvhd = box(b, "mvhd");
    b32(b, 0);
    b32(b, 0); b32(b, 0); b32(b, 1000); b32(b, 1000);
    b32(b, 0x10000); b16(b, 0x100); b16(b, 0);
    b32(b, 0); b32(b, 0);
    matrix(b);
    for (i = 0; i < 6; ++i) b32(b, 0);
    b32(b, 2);
    endbox(b, mvhd);

    trak = box(b, "trak");
    tkhd = box(b, "tkhd");
    b32(b, 7);
    b32(b, 0); b32(b, 0); b32(b, 1); b32(b, 0); b32(b, 1000);
    b32(b, 0); b32(b, 0);
    b16(b, 0); b16(b, 0); b16(b, 0); b16(b, 0);
    matrix(b);
    b32(b, 64u << 16); b32(b, 64u << 16);
    endbox(b, tkhd);

    mdia = box(b, "mdia");
    mdhd = box(b, "mdhd");
    b32(b, 0);
    b32(b, 0); b32(b, 0); b32(b, 1000); b32(b, 1000);
    b16(b, 0x55c4); b16(b, 0);
    endbox(b, mdhd);

    hdlr = box(b, "hdlr");
    b32(b, 0); b32(b, 0);
    bdata(b, "vide", 4);
    b32(b, 0); b32(b, 0); b32(b, 0);
    bdata(b, "VideoHandler", 13);
    endbox(b, hdlr);

    minf = box(b, "minf");
    vmhd = box(b, "vmhd");
    b32(b, 1);
    b16(b, 0); b16(b, 0); b16(b, 0); b16(b, 0);
    endbox(b, vmhd);

    dinf = box(b, "dinf");
    dref = box(b, "dref");
    b32(b, 0); b32(b, 1);
    url = box(b, "url ");
    b32(b, 1);
    endbox(b, url);
    endbox(b, dref);
    endbox(b, dinf);

    stbl = box(b, "stbl");
    stsd = box(b, "stsd");
    b32(b, 0); b32(b, 1);
    entry = box(b, "hev1");
    for (i = 0; i < 6; ++i) b8(b, 0);
    b16(b, 1);
    b16(b, 0); b16(b, 0);
    b32(b, 0); b32(b, 0); b32(b, 0);
    b16(b, 64); b16(b, 64);
    b32(b, 0x480000); b32(b, 0x480000); b32(b, 0);
    b16(b, 1);
    for (i = 0; i < 32; ++i) b8(b, 0);
    b16(b, 0x18); b16(b, 0xffff);

    hvcc = box(b, "hvcC");
    b8(b, 1);
    b8(b, 1);
    b32(b, 0x60000000);
    for (i = 0; i < 6; ++i) b8(b, 0);
    b8(b, 120);
    b16(b, 0xf000);
    b8(b, 0xfc); b8(b, 0xfd);
    b8(b, 0xf8); b8(b, 0xf8);
    b16(b, 0);
    b8(b, 0x0f); /* four-byte NAL lengths */
    b8(b, 3);
    hvcc_array(b, 32, vps);
    hvcc_array(b, 33, sps);
    hvcc_array(b, 34, pps);
    endbox(b, hvcc);
    endbox(b, entry);
    endbox(b, stsd);

    stts = box(b, "stts");
    b32(b, 0); b32(b, 1); b32(b, 1); b32(b, 1000);
    endbox(b, stts);
    stsc = box(b, "stsc");
    b32(b, 0); b32(b, 1);
    b32(b, 1); b32(b, 1); b32(b, 1);
    endbox(b, stsc);
    stsz = box(b, "stsz");
    b32(b, 0); b32(b, 0); b32(b, 1); b32(b, sample_size);
    endbox(b, stsz);
    stco = box(b, "stco");
    b32(b, 0); b32(b, 1);
    chunk_offset = b->len;
    b32(b, 0);
    endbox(b, stco);
    stss = box(b, "stss");
    b32(b, 0); b32(b, 1); b32(b, 1);
    endbox(b, stss);

    endbox(b, stbl);
    endbox(b, minf);
    endbox(b, mdia);
    endbox(b, trak);
    endbox(b, moov);

    mdat = box(b, "mdat");
    patch32(b, chunk_offset, (uint32_t)b->len);
    sample_nal(b, vps);
    sample_nal(b, sps);
    sample_nal(b, pps);
    sample_nal(b, slice);
    endbox(b, mdat);
    return !b->failed;
}

static int write_file(const char *name, const void *bytes, size_t size)
{
    FILE *fp = fopen(name, "wb");
    int ok;
    if (!fp) return 0;
    ok = fwrite(bytes, size, 1, fp) == 1;
    fclose(fp);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static const char drm[] =
        "<GPACDRM type=\"CENC AES-CTR\">\n"
        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
        "first_IV=\"0x0000000000000001\" "
        "key=\"0x00112233445566778899aabbccddeeff\" "
        "KID=\"0x102132435465768798a9bacbdcedfe0f\"/>\n"
        "</GPACDRM>\n";
    char raw_name[256], mp4_name[256], drm_name[256], crypt_filter[512];
    NAL vps, sps, pps, slice;
    BoxBuf mp4 = {{0}, 0, 0};
    GF_FilterSession *fs;
    GF_Err e;
    FILE *fp;

    if (size < 4 || size > 8192) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    sprintf(raw_name, "/tmp/libfuzzer.%d", getpid());
    sprintf(mp4_name, "/tmp/libfuzzer.%d.hev1.mp4", getpid());
    sprintf(drm_name, "/tmp/libfuzzer.%d.cenc.xml", getpid());
    sprintf(crypt_filter, "cecrypt:cfile=%s", drm_name);

    /*
     * Exercise CENC clear-byte calculation first. The two RPS counts come
     * directly from fuzz bytes and retain their entire eight-bit range.
     */
    if (make_vps(&vps) && make_sps(&sps) && make_pps(&pps) &&
        make_slice(data, size, &slice) &&
        make_mp4(&mp4, &vps, &sps, &pps, &slice) &&
        write_file(mp4_name, mp4.bytes, mp4.len) &&
        write_file(drm_name, drm, sizeof(drm) - 1)) {
        fs = gf_fs_new_defaults(0);
        if (fs) {
            if (gf_fs_load_source(fs, mp4_name, NULL, NULL, &e) &&
                gf_fs_load_filter(fs, crypt_filter, &e)) {
                gf_fs_load_filter(fs, "inspect", &e);
                gf_fs_run(fs);
            }
            gf_fs_del(fs);
        }
    }
    unlink(mp4_name);
    unlink(drm_name);

    /* Keep the recorded seed's original bytes-to-source mapping intact. */
    fp = fopen(raw_name, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, raw_name, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(raw_name);
    return 0;
}