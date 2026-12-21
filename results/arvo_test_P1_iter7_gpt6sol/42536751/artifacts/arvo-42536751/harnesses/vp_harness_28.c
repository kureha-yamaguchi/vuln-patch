#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t b[32768];
    size_t n;
} Buffer;

typedef struct {
    uint8_t b[8192];
    size_t bits;
} Bits;

static void byte(Buffer *b, unsigned v)
{
    if (b->n < sizeof(b->b)) b->b[b->n++] = (uint8_t)v;
}

static void be16(Buffer *b, unsigned v)
{
    byte(b, v >> 8);
    byte(b, v);
}

static void be32(Buffer *b, uint32_t v)
{
    byte(b, v >> 24);
    byte(b, v >> 16);
    byte(b, v >> 8);
    byte(b, v);
}

static void bytes(Buffer *b, const uint8_t *p, size_t n)
{
    if (n <= sizeof(b->b) - b->n) {
        memcpy(b->b + b->n, p, n);
        b->n += n;
    }
}

static void zeros(Buffer *b, size_t n)
{
    while (n--) byte(b, 0);
}

static void patch32(Buffer *b, size_t at, uint32_t v)
{
    if (at + 4 > b->n) return;
    b->b[at] = (uint8_t)(v >> 24);
    b->b[at + 1] = (uint8_t)(v >> 16);
    b->b[at + 2] = (uint8_t)(v >> 8);
    b->b[at + 3] = (uint8_t)v;
}

static size_t box(Buffer *b, const char *name)
{
    size_t at = b->n;
    be32(b, 0);
    bytes(b, (const uint8_t *)name, 4);
    return at;
}

static void endbox(Buffer *b, size_t at)
{
    patch32(b, at, (uint32_t)(b->n - at));
}

static void bit(Bits *b, unsigned v)
{
    size_t at = b->bits++;
    if (at >= sizeof(b->b) * 8) return;
    if (!(at & 7)) b->b[at / 8] = 0;
    b->b[at / 8] |= (uint8_t)((v & 1) << (7 - (at & 7)));
}

static void bits(Bits *b, uint64_t v, unsigned n)
{
    while (n--) bit(b, (unsigned)(v >> n));
}

static void ue(Bits *b, unsigned v)
{
    uint32_t code = (uint32_t)v + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1) width++;
    for (i = 1; i < width; i++) bit(b, 0);
    bits(b, code, width);
}

static void trailing(Bits *b)
{
    bit(b, 1);
    while (b->bits & 7) bit(b, 0);
}

static void ptl(Bits *b)
{
    bits(b, 1, 8);                 /* Main profile */
    bits(b, 0x60000000U, 32);
    bits(b, 0x900000000000ULL, 48);
    bits(b, 120, 8);
}

static size_t make_sps(uint8_t *out)
{
    Bits b = {{0}, 0};
    out[0] = 0x42;
    out[1] = 0x01;
    bits(&b, 0, 4);                 /* VPS id */
    bits(&b, 0, 3);                 /* one temporal layer */
    bit(&b, 1);
    ptl(&b);
    ue(&b, 0);                     /* SPS id */
    ue(&b, 1);                     /* 4:2:0 */
    ue(&b, 64);
    ue(&b, 64);
    bit(&b, 0);                    /* no conformance window */
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 4);                     /* eight POC-LSB bits */
    bit(&b, 0);
    ue(&b, 1);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 0);
    bit(&b, 0);                    /* scaling lists */
    bit(&b, 1);                    /* AMP */
    bit(&b, 0);                    /* SAO */
    bit(&b, 0);                    /* PCM */
    ue(&b, 0);                     /* RPS supplied by slice */
    bit(&b, 0);                    /* long-term references */
    bit(&b, 0);                    /* temporal MVP */
    bit(&b, 1);                    /* strong intra smoothing */
    bit(&b, 0);                    /* VUI */
    bit(&b, 0);                    /* SPS extension */
    trailing(&b);
    memcpy(out + 2, b.b, b.bits / 8);
    return 2 + b.bits / 8;
}

static size_t make_pps(uint8_t *out)
{
    Bits b = {{0}, 0};
    out[0] = 0x44;
    out[1] = 0x01;
    ue(&b, 0);
    ue(&b, 0);
    bit(&b, 0);                    /* dependent slices */
    bit(&b, 0);                    /* output flag */
    bits(&b, 0, 3);
    bit(&b, 0);
    bit(&b, 0);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 0);                     /* signed init QP delta zero */
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    ue(&b, 0);                     /* signed chroma offsets zero */
    ue(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 1);                    /* loop filter across slices */
    bit(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    ue(&b, 0);
    bit(&b, 0);
    bit(&b, 0);
    trailing(&b);
    memcpy(out + 2, b.b, b.bits / 8);
    return 2 + b.bits / 8;
}

static size_t make_slice(uint8_t *out, const uint8_t *data, size_t size)
{
    Bits b = {{0}, 0};
    unsigned negative = data[0];
    unsigned positive = data[1];
    unsigned i;
    size_t tail;

    out[0] = 0x02;                 /* TRAIL_R */
    out[1] = 0x01;
    bit(&b, 1);                    /* first slice */
    ue(&b, 0);                     /* PPS id */
    ue(&b, 1);                     /* P slice, not an I slice */
    bits(&b, data[2], 8);          /* POC LSB */
    /*
     * No SPS RPS was declared. Encode the two fuzz-controlled RPS counts
     * without reducing them to the fixed array size being investigated.
     */
    ue(&b, negative);
    ue(&b, positive);
    for (i = 0; i < negative; i++) {
        ue(&b, 0);
        bit(&b, 1);
    }
    for (i = 0; i < positive; i++) {
        ue(&b, 0);
        bit(&b, 1);
    }
    bit(&b, 0);                    /* default active reference count */
    ue(&b, 0);                     /* merge candidates */
    ue(&b, 0);                     /* signed QP delta */
    trailing(&b);

    memcpy(out + 2, b.b, b.bits / 8);
    tail = size < 4096 ? size : 4096;
    memcpy(out + 2 + b.bits / 8, data, tail);
    return 2 + b.bits / 8 + tail;
}

static void sample_nal(Buffer *sample, const uint8_t *nal, size_t n)
{
    be32(sample, (uint32_t)n);
    bytes(sample, nal, n);
}

static void hvcc_array(Buffer *mp4, unsigned type,
                       const uint8_t *nal, size_t n)
{
    byte(mp4, 0x80 | type);
    be16(mp4, 1);
    be16(mp4, (unsigned)n);
    bytes(mp4, nal, n);
}

static void make_mp4(Buffer *mp4, const Buffer *sample,
                     const uint8_t *vps, size_t nv,
                     const uint8_t *sps, size_t ns,
                     const uint8_t *pps, size_t np)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, entry;
    size_t hvcc, stts, stsc, stsz, stco, stco_offset, mdat;
    unsigned i;

    ftyp = box(mp4, "ftyp");
    bytes(mp4, (const uint8_t *)"isom", 4);
    be32(mp4, 0x200);
    bytes(mp4, (const uint8_t *)"isomiso6mp41", 12);
    endbox(mp4, ftyp);

    moov = box(mp4, "moov");
    mvhd = box(mp4, "mvhd");
    be32(mp4, 0);
    zeros(mp4, 8);
    be32(mp4, 1000);
    be32(mp4, 1000);
    be32(mp4, 0x00010000);
    be16(mp4, 0x0100);
    zeros(mp4, 10);
    for (i = 0; i < 9; i++)
        be32(mp4, (i == 0 || i == 4) ? 0x10000 :
                     (i == 8 ? 0x40000000 : 0));
    zeros(mp4, 24);
    be32(mp4, 2);
    endbox(mp4, mvhd);

    trak = box(mp4, "trak");
    tkhd = box(mp4, "tkhd");
    be32(mp4, 7);
    zeros(mp4, 8);
    be32(mp4, 1);
    be32(mp4, 0);
    be32(mp4, 1000);
    zeros(mp4, 8);
    zeros(mp4, 8);
    for (i = 0; i < 9; i++)
        be32(mp4, (i == 0 || i == 4) ? 0x10000 :
                     (i == 8 ? 0x40000000 : 0));
    be32(mp4, 64U << 16);
    be32(mp4, 64U << 16);
    endbox(mp4, tkhd);

    mdia = box(mp4, "mdia");
    mdhd = box(mp4, "mdhd");
    be32(mp4, 0);
    zeros(mp4, 8);
    be32(mp4, 1000);
    be32(mp4, 1000);
    be16(mp4, 0x55c4);
    be16(mp4, 0);
    endbox(mp4, mdhd);

    hdlr = box(mp4, "hdlr");
    be32(mp4, 0);
    be32(mp4, 0);
    bytes(mp4, (const uint8_t *)"vide", 4);
    zeros(mp4, 12);
    byte(mp4, 0);
    endbox(mp4, hdlr);

    minf = box(mp4, "minf");
    vmhd = box(mp4, "vmhd");
    be32(mp4, 1);
    zeros(mp4, 8);
    endbox(mp4, vmhd);
    dinf = box(mp4, "dinf");
    dref = box(mp4, "dref");
    be32(mp4, 0);
    be32(mp4, 1);
    url = box(mp4, "url ");
    be32(mp4, 1);
    endbox(mp4, url);
    endbox(mp4, dref);
    endbox(mp4, dinf);

    stbl = box(mp4, "stbl");
    stsd = box(mp4, "stsd");
    be32(mp4, 0);
    be32(mp4, 1);
    entry = box(mp4, "hvc1");
    zeros(mp4, 6);
    be16(mp4, 1);
    zeros(mp4, 16);
    be16(mp4, 64);
    be16(mp4, 64);
    be32(mp4, 0x00480000);
    be32(mp4, 0x00480000);
    be32(mp4, 0);
    be16(mp4, 1);
    zeros(mp4, 32);
    be16(mp4, 24);
    be16(mp4, 0xffff);

    hvcc = box(mp4, "hvcC");
    byte(mp4, 1);
    byte(mp4, 1);
    be32(mp4, 0x60000000);
    byte(mp4, 0x90);
    zeros(mp4, 5);
    byte(mp4, 120);
    be16(mp4, 0xf000);
    byte(mp4, 0xfc);
    byte(mp4, 0xfd);
    byte(mp4, 0xf8);
    byte(mp4, 0xf8);
    be16(mp4, 0);
    byte(mp4, 0x0f);               /* four-byte NAL lengths */
    byte(mp4, 3);
    hvcc_array(mp4, 32, vps, nv);
    hvcc_array(mp4, 33, sps, ns);
    hvcc_array(mp4, 34, pps, np);
    endbox(mp4, hvcc);
    endbox(mp4, entry);
    endbox(mp4, stsd);

    stts = box(mp4, "stts");
    be32(mp4, 0);
    be32(mp4, 1);
    be32(mp4, 1);
    be32(mp4, 1000);
    endbox(mp4, stts);
    stsc = box(mp4, "stsc");
    be32(mp4, 0);
    be32(mp4, 1);
    be32(mp4, 1);
    be32(mp4, 1);
    be32(mp4, 1);
    endbox(mp4, stsc);
    stsz = box(mp4, "stsz");
    be32(mp4, 0);
    be32(mp4, 0);
    be32(mp4, 1);
    be32(mp4, (uint32_t)sample->n);
    endbox(mp4, stsz);
    stco = box(mp4, "stco");
    be32(mp4, 0);
    be32(mp4, 1);
    stco_offset = mp4->n;
    be32(mp4, 0);
    endbox(mp4, stco);
    endbox(mp4, stbl);
    endbox(mp4, minf);
    endbox(mp4, mdia);
    endbox(mp4, trak);
    endbox(mp4, moov);

    mdat = box(mp4, "mdat");
    patch32(mp4, stco_offset, (uint32_t)(mdat + 8));
    bytes(mp4, sample->b, sample->n);
    endbox(mp4, mdat);
}

static int write_file(const char *name, const uint8_t *p, size_t n)
{
    FILE *f = fopen(name, "wb");
    int ok;
    if (!f) return 0;
    ok = fwrite(p, 1, n, f) == n;
    fclose(f);
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t vps[] = {
        0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60,
        0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x03, 0x00, 0x5d, 0x95, 0x98, 0x09
    };
    uint8_t sps[256], pps[256], slice[8192];
    size_t ns, np, nl;
    Buffer *sample, *mp4;
    char generated[256], keys[256], original[256], crypt_arg[512];
    FILE *kf;
    GF_FilterSession *fs;
    GF_Err e;

    if (size < 3 || size > 8192) return 0;

    ns = make_sps(sps);
    np = make_pps(pps);
    nl = make_slice(slice, data, size);
    sample = (Buffer *)calloc(1, sizeof(*sample));
    mp4 = (Buffer *)calloc(1, sizeof(*mp4));
    if (!sample || !mp4) {
        free(sample);
        free(mp4);
        return 0;
    }

    sample_nal(sample, vps, sizeof(vps));
    sample_nal(sample, sps, ns);
    sample_nal(sample, pps, np);
    sample_nal(sample, slice, nl);
    make_mp4(mp4, sample, vps, sizeof(vps), sps, ns, pps, np);
    free(sample);

    snprintf(generated, sizeof(generated), "/tmp/libfuzzer.cenc.%d.mp4", getpid());
    snprintf(keys, sizeof(keys), "/tmp/libfuzzer.cenc.%d.xml", getpid());
    snprintf(original, sizeof(original), "/tmp/libfuzzer.%d", getpid());

    kf = fopen(keys, "wb");
    if (kf) {
        fputs("<GPACDRM type=\"CENC AES-CTR\">"
              "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
              "key=\"0x00112233445566778899AABBCCDDEEFF\" "
              "IV_size=\"8\" first_IV=\"0x0000000000000000\"/>"
              "</GPACDRM>", kf);
        fclose(kf);
    }

    /*
     * Exercise the sample-encryption caller first. The clear hvc1 track
     * supplies hvcC parameter sets and a length-prefixed P-slice sample;
     * cecrypt computes clear NAL-header bytes while encrypting that sample.
     */
    if (kf && write_file(generated, mp4->b, mp4->n)) {
        fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Filter *src = gf_fs_load_source(fs, generated, NULL, NULL, &e);
            GF_Filter *crypt;
            GF_Filter *sink;
            snprintf(crypt_arg, sizeof(crypt_arg), "cecrypt:cfile=%s", keys);
            crypt = gf_fs_load_filter(fs, crypt_arg, &e);
            sink = gf_fs_load_filter(fs, "inspect", &e);
            if (src && crypt && sink) gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }
    free(mp4);
    unlink(generated);
    unlink(keys);

    /*
     * Preserve the reference harness's unmodified file-input mapping for
     * the recorded PoC, after the independent CENC route has run.
     */
    if (write_file(original, data, size)) {
        fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, original, NULL, NULL, &e);
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
        unlink(original);
    }
    return 0;
}