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
    int error;
} Buffer;

typedef struct {
    uint8_t bytes[2048];
    size_t bits;
    int error;
} Bits;

static void append(Buffer *b, const void *src, size_t n)
{
    if (b->error || n > sizeof(b->bytes) - b->len) {
        b->error = 1;
        return;
    }
    memcpy(b->bytes + b->len, src, n);
    b->len += n;
}

static void zeros(Buffer *b, size_t n)
{
    if (b->error || n > sizeof(b->bytes) - b->len) {
        b->error = 1;
        return;
    }
    memset(b->bytes + b->len, 0, n);
    b->len += n;
}

static void u8(Buffer *b, unsigned v)
{
    uint8_t x = (uint8_t)v;
    append(b, &x, 1);
}

static void u16(Buffer *b, unsigned v)
{
    u8(b, v >> 8);
    u8(b, v);
}

static void u32(Buffer *b, uint32_t v)
{
    u8(b, v >> 24);
    u8(b, v >> 16);
    u8(b, v >> 8);
    u8(b, v);
}

static void patch32(Buffer *b, size_t at, uint32_t v)
{
    if (at + 4 > b->len) {
        b->error = 1;
        return;
    }
    b->bytes[at] = (uint8_t)(v >> 24);
    b->bytes[at + 1] = (uint8_t)(v >> 16);
    b->bytes[at + 2] = (uint8_t)(v >> 8);
    b->bytes[at + 3] = (uint8_t)v;
}

static size_t box(Buffer *b, const char name[4])
{
    size_t at = b->len;
    u32(b, 0);
    append(b, name, 4);
    return at;
}

static void endbox(Buffer *b, size_t at)
{
    if (b->len < at || b->len - at > UINT32_MAX) {
        b->error = 1;
        return;
    }
    patch32(b, at, (uint32_t)(b->len - at));
}

static void bit(Bits *b, unsigned v)
{
    if (b->bits >= sizeof(b->bytes) * 8) {
        b->error = 1;
        return;
    }
    if (!(b->bits & 7))
        b->bytes[b->bits / 8] = 0;
    if (v & 1)
        b->bytes[b->bits / 8] |= (uint8_t)(0x80u >> (b->bits & 7));
    b->bits++;
}

static void bits(Bits *b, uint64_t v, unsigned n)
{
    while (n)
        bit(b, (unsigned)((v >> --n) & 1));
}

static void ue(Bits *b, unsigned v)
{
    unsigned n = 0;
    unsigned x = v + 1;
    unsigned t = x;
    while (t >>= 1)
        n++;
    bits(b, 0, n);
    bits(b, x, n + 1);
}

static void rbsp_end(Bits *b)
{
    bit(b, 1);
    while (b->bits & 7)
        bit(b, 0);
}

static void profile(Bits *b)
{
    bits(b, 1, 8);           /* Main profile */
    bits(b, 0x80000000u, 32);
    bits(b, 0, 48);
    bits(b, 120, 8);
}

static size_t make_vps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4001, 16);
    bits(b, 0, 4);
    bits(b, 1, 1);
    bits(b, 1, 1);
    bits(b, 0, 6);
    bits(b, 0, 3);
    bits(b, 1, 1);
    bits(b, 0xffff, 16);
    profile(b);
    bit(b, 0);
    ue(b, 4);
    ue(b, 0);
    ue(b, 0);
    bits(b, 0, 6);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    rbsp_end(b);
    return b->error ? 0 : b->bits / 8;
}

static size_t make_sps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4201, 16);
    bits(b, 0, 4);
    bits(b, 0, 3);
    bit(b, 1);
    profile(b);
    ue(b, 0);
    ue(b, 1);
    ue(b, 64);
    ue(b, 64);
    bit(b, 0);
    ue(b, 0);
    ue(b, 0);
    ue(b, 4);
    bit(b, 0);
    ue(b, 4);
    ue(b, 0);
    ue(b, 0);
    ue(b, 0);
    ue(b, 3);
    ue(b, 0);
    ue(b, 3);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);               /* No RPS in SPS: slice supplies it. */
    bit(b, 0);
    bit(b, 0);
    bit(b, 1);
    bit(b, 0);
    bit(b, 0);
    rbsp_end(b);
    return b->error ? 0 : b->bits / 8;
}

static size_t make_pps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4401, 16);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    bits(b, 0, 3);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    rbsp_end(b);
    return b->error ? 0 : b->bits / 8;
}

static size_t make_slice(Bits *b, const uint8_t *data)
{
    unsigned i;
    unsigned negative = data[0];
    unsigned positive = data[1];

    memset(b, 0, sizeof(*b));
    bits(b, 0x0201, 16);     /* HEVC TRAIL_R */
    bit(b, 1);              /* first_slice_segment_in_pic_flag */
    ue(b, 0);               /* PPS 0 */
    ue(b, (data[2] & 1) ? 0 : 1); /* B or P, never an I slice */
    bits(b, data[3], 8);    /* slice_pic_order_cnt_lsb */

    /* Explicit short-term RPS. Do not clamp either fuzz-controlled count. */
    ue(b, negative);
    ue(b, positive);
    for (i = 0; i < negative; i++) {
        ue(b, 0);
        bit(b, i == 0);
    }
    for (i = 0; i < positive; i++) {
        ue(b, 0);
        bit(b, i == 0);
    }

    bit(b, 0);              /* num_ref_idx_active_override_flag */
    if (data[2] & 1)
        bit(b, 0);          /* mvd_l1_zero_flag */
    ue(b, 0);               /* five_minus_max_num_merge_cand */
    ue(b, 0);               /* slice_qp_delta = 0 */
    rbsp_end(b);
    return b->error ? 0 : b->bits / 8;
}

static void sample_nal(Buffer *b, const uint8_t *nal, size_t n)
{
    u32(b, (uint32_t)n);
    append(b, nal, n);
}

static void config_array(Buffer *b, unsigned type, const Bits *nal, size_t n)
{
    u8(b, 0x80 | type);
    u16(b, 1);
    u16(b, (unsigned)n);
    append(b, nal->bytes, n);
}

static int make_mp4(Buffer *out, const uint8_t *data, size_t size)
{
    Bits vps, sps, pps, slice;
    Buffer sample = {{0}, 0, 0};
    size_t nv, ns, np, nl;
    size_t ftyp, moov, trak, mdia, minf, dinf, dref, stbl;
    size_t stsd, hvc1, hvcc, mdat, stco_offset;
    size_t i;

    nv = make_vps(&vps);
    ns = make_sps(&sps);
    np = make_pps(&pps);
    nl = make_slice(&slice, data);
    if (!nv || !ns || !np || !nl)
        return 0;

    sample_nal(&sample, vps.bytes, nv);
    sample_nal(&sample, sps.bytes, ns);
    sample_nal(&sample, pps.bytes, np);
    sample_nal(&sample, slice.bytes, nl);
    /* Also retain the unmodified fuzz input as a length-prefixed NAL. */
    sample_nal(&sample, data, size);
    if (sample.error)
        return 0;

    memset(out, 0, sizeof(*out));

    ftyp = box(out, "ftyp");
    append(out, "isom", 4);
    u32(out, 0x200);
    append(out, "isomiso6hvc1cenc", 16);
    endbox(out, ftyp);

    moov = box(out, "moov");
    {
        size_t mvhd = box(out, "mvhd");
        u32(out, 0);
        u32(out, 0);
        u32(out, 0);
        u32(out, 90000);
        u32(out, 3000);
        u32(out, 0x00010000);
        u16(out, 0x0100);
        zeros(out, 10);
        u32(out, 0x00010000); u32(out, 0); u32(out, 0);
        u32(out, 0); u32(out, 0x00010000); u32(out, 0);
        u32(out, 0); u32(out, 0); u32(out, 0x40000000);
        zeros(out, 24);
        u32(out, 2);
        endbox(out, mvhd);
    }

    trak = box(out, "trak");
    {
        size_t tkhd = box(out, "tkhd");
        u32(out, 7);
        u32(out, 0);
        u32(out, 0);
        u32(out, 1);
        u32(out, 0);
        u32(out, 3000);
        zeros(out, 8);
        u16(out, 0);
        u16(out, 0);
        u16(out, 0);
        u16(out, 0);
        u32(out, 0x00010000); u32(out, 0); u32(out, 0);
        u32(out, 0); u32(out, 0x00010000); u32(out, 0);
        u32(out, 0); u32(out, 0); u32(out, 0x40000000);
        u32(out, 64 << 16);
        u32(out, 64 << 16);
        endbox(out, tkhd);
    }

    mdia = box(out, "mdia");
    {
        size_t mdhd = box(out, "mdhd");
        u32(out, 0);
        u32(out, 0);
        u32(out, 0);
        u32(out, 90000);
        u32(out, 3000);
        u16(out, 0x55c4);
        u16(out, 0);
        endbox(out, mdhd);
    }
    {
        size_t hdlr = box(out, "hdlr");
        u32(out, 0);
        u32(out, 0);
        append(out, "vide", 4);
        zeros(out, 12);
        append(out, "HEVC", 5);
        endbox(out, hdlr);
    }

    minf = box(out, "minf");
    {
        size_t vmhd = box(out, "vmhd");
        u32(out, 1);
        zeros(out, 8);
        endbox(out, vmhd);
    }
    dinf = box(out, "dinf");
    dref = box(out, "dref");
    u32(out, 0);
    u32(out, 1);
    {
        size_t url = box(out, "url ");
        u32(out, 1);
        endbox(out, url);
    }
    endbox(out, dref);
    endbox(out, dinf);

    stbl = box(out, "stbl");
    stsd = box(out, "stsd");
    u32(out, 0);
    u32(out, 1);
    hvc1 = box(out, "hvc1");
    zeros(out, 6);
    u16(out, 1);
    zeros(out, 16);
    u16(out, 64);
    u16(out, 64);
    u32(out, 0x00480000);
    u32(out, 0x00480000);
    u32(out, 0);
    u16(out, 1);
    zeros(out, 32);
    u16(out, 24);
    u16(out, 0xffff);

    hvcc = box(out, "hvcC");
    u8(out, 1);
    u8(out, 1);
    u32(out, 0x80000000u);
    zeros(out, 6);
    u8(out, 120);
    u16(out, 0xf000);
    u8(out, 0xfc);
    u8(out, 0xfd);
    u8(out, 0xf8);
    u8(out, 0xf8);
    u16(out, 0);
    u8(out, 0x0f);          /* Four-byte NAL length prefixes. */
    u8(out, 3);
    config_array(out, 32, &vps, nv);
    config_array(out, 33, &sps, ns);
    config_array(out, 34, &pps, np);
    endbox(out, hvcc);
    endbox(out, hvc1);
    endbox(out, stsd);

    {
        size_t stts = box(out, "stts");
        u32(out, 0); u32(out, 1);
        u32(out, 1); u32(out, 3000);
        endbox(out, stts);
    }
    {
        size_t stsc = box(out, "stsc");
        u32(out, 0); u32(out, 1);
        u32(out, 1); u32(out, 1); u32(out, 1);
        endbox(out, stsc);
    }
    {
        size_t stsz = box(out, "stsz");
        u32(out, 0); u32(out, 0); u32(out, 1);
        u32(out, (uint32_t)sample.len);
        endbox(out, stsz);
    }
    {
        size_t stco = box(out, "stco");
        u32(out, 0); u32(out, 1);
        stco_offset = out->len;
        u32(out, 0);
        endbox(out, stco);
    }
    {
        size_t stss = box(out, "stss");
        u32(out, 0); u32(out, 1); u32(out, 1);
        endbox(out, stss);
    }

    endbox(out, stbl);
    endbox(out, minf);
    endbox(out, mdia);
    endbox(out, trak);
    endbox(out, moov);

    mdat = box(out, "mdat");
    append(out, sample.bytes, sample.len);
    endbox(out, mdat);
    patch32(out, stco_offset, (uint32_t)(mdat + 8));

    /* Keep the writer's bounds check effective even if a box was malformed. */
    i = out->len;
    return !out->error && i <= sizeof(out->bytes);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    char mp4name[256];
    char drmname[256];
    char filtername[512];
    Buffer *mp4;
    FILE *fp;
    GF_FilterSession *fs;
    GF_Err e;

    if (size < 4 || size > 8192)
        return 0;

    /* Preserve the reference target's exact raw-file mapping for the PoC. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    sprintf(mp4name, "/tmp/libfuzzer.cenc.%d.mp4", getpid());
    sprintf(drmname, "/tmp/libfuzzer.cenc.%d.xml", getpid());

    mp4 = (Buffer *)malloc(sizeof(*mp4));
    if (mp4 && make_mp4(mp4, data, size)) {
        fp = fopen(mp4name, "wb");
        if (fp) {
            fwrite(mp4->bytes, mp4->len, 1, fp);
            fclose(fp);

            fp = fopen(drmname, "wb");
            if (fp) {
                fputs("<?xml version=\"1.0\"?>\n"
                      "<GPACDRM type=\"CENC AES-CTR\">\n"
                      " <CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
                      "IV_size=\"8\" first_IV=\"0x0000000000000000\" "
                      "KID=\"0x00112233445566778899aabbccddeeff\" "
                      "key=\"0x00112233445566778899aabbccddeeff\"/>\n"
                      "</GPACDRM>\n", fp);
                fclose(fp);

                /* Run the HEVC sample through CENC encryption before the
                   original inspect route can encounter the seeded crash. */
                fs = gf_fs_new_defaults(0);
                if (fs) {
                    gf_fs_load_source(fs, mp4name, NULL, NULL, &e);
                    snprintf(filtername, sizeof(filtername),
                             "cecrypt:cfile=%s", drmname);
                    gf_fs_load_filter(fs, filtername, &e);
                    gf_fs_load_filter(fs, "inspect", &e);
                    gf_fs_run(fs);
                    gf_fs_del(fs);
                }
            }
        }
    }
    free(mp4);
    unlink(drmname);
    unlink(mp4name);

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