#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *p;
    size_t n, cap;
    int failed;
} Buffer;

typedef struct {
    uint8_t p[4096];
    size_t bits;
    int failed;
} Bits;

static void byte(Buffer *b, uint8_t v)
{
    if (b->n >= b->cap) {
        b->failed = 1;
        return;
    }
    b->p[b->n++] = v;
}

static void be16(Buffer *b, uint32_t v)
{
    byte(b, (uint8_t)(v >> 8));
    byte(b, (uint8_t)v);
}

static void be32(Buffer *b, uint32_t v)
{
    byte(b, (uint8_t)(v >> 24));
    byte(b, (uint8_t)(v >> 16));
    byte(b, (uint8_t)(v >> 8));
    byte(b, (uint8_t)v);
}

static void bytes(Buffer *b, const uint8_t *p, size_t n)
{
    if (n > b->cap - b->n) {
        b->failed = 1;
        return;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
}

static void patch32(Buffer *b, size_t at, uint32_t v)
{
    if (at > b->n || b->n - at < 4) {
        b->failed = 1;
        return;
    }
    b->p[at] = (uint8_t)(v >> 24);
    b->p[at + 1] = (uint8_t)(v >> 16);
    b->p[at + 2] = (uint8_t)(v >> 8);
    b->p[at + 3] = (uint8_t)v;
}

static size_t box(Buffer *b, const char *type)
{
    size_t start = b->n;
    be32(b, 0);
    bytes(b, (const uint8_t *)type, 4);
    return start;
}

static void endbox(Buffer *b, size_t start)
{
    patch32(b, start, (uint32_t)(b->n - start));
}

static void putbits(Bits *b, uint32_t value, unsigned count)
{
    unsigned i;
    if (count > 32 || b->bits > sizeof(b->p) * 8 - count) {
        b->failed = 1;
        return;
    }
    for (i = count; i; --i) {
        size_t pos = b->bits++;
        if ((value >> (i - 1)) & 1)
            b->p[pos / 8] |= (uint8_t)(0x80u >> (pos % 8));
    }
}

static void ue(Bits *b, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1) ++width;
    for (i = 1; i < width; ++i) putbits(b, 0, 1);
    putbits(b, code, width);
}

static void trailing(Bits *b)
{
    putbits(b, 1, 1);
    while (b->bits & 7) putbits(b, 0, 1);
}

static void profile(Bits *b)
{
    putbits(b, 1, 8);           /* Main profile */
    putbits(b, 0x60000000, 32); /* profile compatibility */
    putbits(b, 0, 32);
    putbits(b, 0, 16);          /* constraint flags */
    putbits(b, 120, 8);        /* level */
}

/* Turn an RBSP into a two-byte-header HEVC NAL, inserting prevention bytes. */
static size_t nal(uint8_t *out, size_t capacity, unsigned type, const Bits *rbsp)
{
    size_t i, n = 0, zeroes = 0;
    if (rbsp->failed || capacity < 2) return 0;
    out[n++] = (uint8_t)(type << 1);
    out[n++] = 1;
    for (i = 0; i < (rbsp->bits + 7) / 8; ++i) {
        uint8_t v = rbsp->p[i];
        if (zeroes >= 2 && v <= 3) {
            if (n == capacity) return 0;
            out[n++] = 3;
            zeroes = 0;
        }
        if (n == capacity) return 0;
        out[n++] = v;
        zeroes = v ? 0 : zeroes + 1;
    }
    return n;
}

static size_t make_vps(uint8_t *out, size_t cap)
{
    Bits b = {{0}, 0, 0};
    putbits(&b, 0, 4);
    putbits(&b, 1, 1);
    putbits(&b, 1, 1);
    putbits(&b, 0, 6);
    putbits(&b, 0, 3);
    putbits(&b, 1, 1);
    putbits(&b, 0xffff, 16);
    profile(&b);
    putbits(&b, 0, 1);
    ue(&b, 4);
    ue(&b, 0);
    ue(&b, 0);
    putbits(&b, 0, 6);
    ue(&b, 0);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    trailing(&b);
    return nal(out, cap, 32, &b);
}

static size_t make_sps(uint8_t *out, size_t cap)
{
    Bits b = {{0}, 0, 0};
    putbits(&b, 0, 4);
    putbits(&b, 0, 3);
    putbits(&b, 1, 1);
    profile(&b);
    ue(&b, 0); /* SPS id */
    ue(&b, 1); /* 4:2:0 */
    ue(&b, 64);
    ue(&b, 64);
    putbits(&b, 0, 1); /* no conformance window */
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 4); /* eight-bit POC LSB */
    putbits(&b, 0, 1);
    ue(&b, 4);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 3);
    ue(&b, 0);
    ue(&b, 0);
    putbits(&b, 0, 1); /* scaling lists */
    putbits(&b, 0, 1); /* AMP */
    putbits(&b, 0, 1); /* SAO */
    putbits(&b, 0, 1); /* PCM */
    ue(&b, 0);         /* no SPS short-term RPS: slice supplies one */
    putbits(&b, 0, 1); /* long-term references */
    putbits(&b, 0, 1); /* temporal MVP */
    putbits(&b, 1, 1); /* strong intra smoothing */
    putbits(&b, 0, 1); /* VUI */
    putbits(&b, 0, 1); /* SPS extensions */
    trailing(&b);
    return nal(out, cap, 33, &b);
}

static size_t make_pps(uint8_t *out, size_t cap)
{
    Bits b = {{0}, 0, 0};
    ue(&b, 0);
    ue(&b, 0);
    putbits(&b, 0, 1); /* dependent slices */
    putbits(&b, 0, 1); /* output flag */
    putbits(&b, 0, 3);
    putbits(&b, 0, 1); /* sign-data hiding */
    putbits(&b, 0, 1); /* CABAC initialization */
    ue(&b, 0);         /* one active L0 reference */
    ue(&b, 0);
    ue(&b, 0);         /* signed init_qp_minus26 = 0 */
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    ue(&b, 0);         /* signed chroma offsets = 0 */
    ue(&b, 0);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 0, 1);
    putbits(&b, 1, 1); /* loop filtering across slices */
    putbits(&b, 0, 1); /* deblocking control */
    putbits(&b, 0, 1); /* scaling lists */
    putbits(&b, 0, 1); /* list modification */
    ue(&b, 0);
    putbits(&b, 0, 1); /* slice-header extension */
    putbits(&b, 0, 1); /* PPS extension */
    trailing(&b);
    return nal(out, cap, 34, &b);
}

static size_t make_slice(uint8_t *out, size_t cap,
                         const uint8_t *data, size_t size)
{
    Bits b = {{0}, 0, 0};
    uint32_t negative = data[0], positive = data[1], i;
    putbits(&b, 1, 1); /* first slice segment */
    ue(&b, 0);         /* PPS id */
    ue(&b, 1);         /* P slice, not I */
    putbits(&b, size > 2 ? data[2] : 0, 8);
    /* With zero SPS RPS entries, the slice's RPS is explicit. Neither
       count is reduced to the fixed array capacity. */
    ue(&b, negative);
    ue(&b, positive);
    for (i = 0; i < negative; ++i) {
        ue(&b, 0);
        putbits(&b, 1, 1);
    }
    for (i = 0; i < positive; ++i) {
        ue(&b, 0);
        putbits(&b, 1, 1);
    }
    putbits(&b, 0, 1); /* default active reference counts */
    ue(&b, 0);         /* five_minus_max_num_merge_cand */
    ue(&b, 0);         /* signed slice_qp_delta = 0 */
    putbits(&b, 1, 1); /* loop filtering across slices */
    trailing(&b);
    return nal(out, cap, 1, &b);
}

static void sample_nal(Buffer *sample, const uint8_t *p, size_t n)
{
    be32(sample, (uint32_t)n);
    bytes(sample, p, n);
}

static void identity_matrix(Buffer *b)
{
    be32(b, 0x00010000);
    be32(b, 0);
    be32(b, 0);
    be32(b, 0);
    be32(b, 0x00010000);
    be32(b, 0);
    be32(b, 0);
    be32(b, 0);
    be32(b, 0x40000000);
}

static void write_mp4(Buffer *movie, const Buffer *sample,
                      const uint8_t *vps, size_t nv,
                      const uint8_t *sps, size_t ns,
                      const uint8_t *pps, size_t np)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, entry;
    size_t hvcc, stts, stsc, stsz, stco, stss, mdat, offset;
    const uint8_t *sets[3] = {vps, sps, pps};
    size_t lengths[3] = {nv, ns, np};
    unsigned i;

    ftyp = box(movie, "ftyp");
    bytes(movie, (const uint8_t *)"isom", 4);
    be32(movie, 0x200);
    bytes(movie, (const uint8_t *)"isomiso6mp41", 12);
    endbox(movie, ftyp);

    moov = box(movie, "moov");
    mvhd = box(movie, "mvhd");
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 1000);
    be32(movie, 1000);
    be32(movie, 0x00010000);
    be16(movie, 0x0100);
    be16(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    identity_matrix(movie);
    for (i = 0; i < 6; ++i) be32(movie, 0);
    be32(movie, 2);
    endbox(movie, mvhd);

    trak = box(movie, "trak");
    tkhd = box(movie, "tkhd");
    be32(movie, 7);
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 1);
    be32(movie, 0);
    be32(movie, 1000);
    be32(movie, 0);
    be32(movie, 0);
    be16(movie, 0);
    be16(movie, 0);
    be16(movie, 0);
    be16(movie, 0);
    identity_matrix(movie);
    be32(movie, 64u << 16);
    be32(movie, 64u << 16);
    endbox(movie, tkhd);

    mdia = box(movie, "mdia");
    mdhd = box(movie, "mdhd");
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 1000);
    be32(movie, 1000);
    be16(movie, 0x55c4); /* und */
    be16(movie, 0);
    endbox(movie, mdhd);

    hdlr = box(movie, "hdlr");
    be32(movie, 0);
    be32(movie, 0);
    bytes(movie, (const uint8_t *)"vide", 4);
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    byte(movie, 0);
    endbox(movie, hdlr);

    minf = box(movie, "minf");
    vmhd = box(movie, "vmhd");
    be32(movie, 1);
    be16(movie, 0);
    be16(movie, 0);
    be16(movie, 0);
    be16(movie, 0);
    endbox(movie, vmhd);

    dinf = box(movie, "dinf");
    dref = box(movie, "dref");
    be32(movie, 0);
    be32(movie, 1);
    url = box(movie, "url ");
    be32(movie, 1);
    endbox(movie, url);
    endbox(movie, dref);
    endbox(movie, dinf);

    stbl = box(movie, "stbl");
    stsd = box(movie, "stsd");
    be32(movie, 0);
    be32(movie, 1);
    entry = box(movie, "hvc1");
    for (i = 0; i < 6; ++i) byte(movie, 0);
    be16(movie, 1);
    be16(movie, 0);
    be16(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 0);
    be16(movie, 64);
    be16(movie, 64);
    be32(movie, 0x00480000);
    be32(movie, 0x00480000);
    be32(movie, 0);
    be16(movie, 1);
    for (i = 0; i < 32; ++i) byte(movie, 0);
    be16(movie, 24);
    be16(movie, 0xffff);

    hvcc = box(movie, "hvcC");
    byte(movie, 1);
    byte(movie, 1);
    be32(movie, 0x60000000);
    be32(movie, 0);
    be16(movie, 0);
    byte(movie, 120);
    be16(movie, 0xf000);
    byte(movie, 0xfc);
    byte(movie, 0xfd);
    byte(movie, 0xf8);
    byte(movie, 0xf8);
    be16(movie, 0);
    byte(movie, 0x0f); /* four-byte NAL lengths */
    byte(movie, 3);
    for (i = 0; i < 3; ++i) {
        byte(movie, (uint8_t)(0xa0 + i));
        be16(movie, 1);
        be16(movie, (uint32_t)lengths[i]);
        bytes(movie, sets[i], lengths[i]);
    }
    endbox(movie, hvcc);
    endbox(movie, entry);
    endbox(movie, stsd);

    stts = box(movie, "stts");
    be32(movie, 0);
    be32(movie, 1);
    be32(movie, 1);
    be32(movie, 1000);
    endbox(movie, stts);

    stsc = box(movie, "stsc");
    be32(movie, 0);
    be32(movie, 1);
    be32(movie, 1);
    be32(movie, 1);
    be32(movie, 1);
    endbox(movie, stsc);

    stsz = box(movie, "stsz");
    be32(movie, 0);
    be32(movie, 0);
    be32(movie, 1);
    be32(movie, (uint32_t)sample->n);
    endbox(movie, stsz);

    stco = box(movie, "stco");
    be32(movie, 0);
    be32(movie, 1);
    offset = movie->n;
    be32(movie, 0);
    endbox(movie, stco);

    stss = box(movie, "stss");
    be32(movie, 0);
    be32(movie, 1);
    be32(movie, 1);
    endbox(movie, stss);

    endbox(movie, stbl);
    endbox(movie, minf);
    endbox(movie, mdia);
    endbox(movie, trak);
    endbox(movie, moov);

    mdat = box(movie, "mdat");
    patch32(movie, offset, (uint32_t)movie->n);
    bytes(movie, sample->p, sample->n);
    endbox(movie, mdat);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static int config_ready;
    static char config_name[256];
    static const char config[] =
        "<?xml version=\"1.0\"?>\n"
        "<GPACDRM type=\"CENC AES-CTR\">\n"
        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
        "first_IV=\"0000000000000000\" "
        "key=\"00112233445566778899AABBCCDDEEFF\" "
        "KID=\"00112233445566778899AABBCCDDEEFF\"/>\n"
        "</GPACDRM>\n";
    char filename[256], movie_name[256], crypt_filter[512];
    uint8_t vps[4096], sps[4096], pps[4096], slice[4096];
    uint8_t sample_storage[12288], movie_storage[32768];
    Buffer sample = {sample_storage, 0, sizeof(sample_storage), 0};
    Buffer movie = {movie_storage, 0, sizeof(movie_storage), 0};
    size_t nv, ns, np, nl;
    GF_Err e;
    GF_FilterSession *fs;
    FILE *fp;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        sprintf(config_name, "/tmp/libfuzzer.%d.cenc.xml", getpid());
        fp = fopen(config_name, "wb");
        if (fp) {
            config_ready = fwrite(config, sizeof(config) - 1, 1, fp) == 1;
            fclose(fp);
        }
        initialized = 1;
    }

    sprintf(movie_name, "/tmp/libfuzzer.%d.cenc.mp4", getpid());

    if (config_ready && size >= 2 && size <= 8192) {
        nv = make_vps(vps, sizeof(vps));
        ns = make_sps(sps, sizeof(sps));
        np = make_pps(pps, sizeof(pps));
        nl = make_slice(slice, sizeof(slice), data, size);

        if (nv && ns && np && nl) {
            sample_nal(&sample, vps, nv);
            sample_nal(&sample, sps, ns);
            sample_nal(&sample, pps, np);
            sample_nal(&sample, slice, nl);
            /* Retain fuzzed slice data after the constructed RPS header. */
            if (size > 2) {
                size_t payload = size - 2;
                if (payload > 2048) payload = 2048;
                bytes(&sample, data + 2, payload);
            }

            if (!sample.failed) {
                write_mp4(&movie, &sample, vps, nv, sps, ns, pps, np);
                if (!movie.failed) {
                    fp = fopen(movie_name, "wb");
                    if (fp) {
                        int written = fwrite(movie.p, movie.n, 1, fp) == 1;
                        fclose(fp);
                        if (written) {
                            /* Encrypt a clear HEVC track: CENC must determine
                               clear NAL-header bytes before emitting samples. */
                            fs = gf_fs_new_defaults(0);
                            if (fs) {
                                gf_fs_load_source(fs, movie_name, NULL, NULL, &e);
                                sprintf(crypt_filter, "cecrypt:cfile=%s",
                                        config_name);
                                gf_fs_load_filter(fs, crypt_filter, &e);
                                gf_fs_load_filter(fs, "inspect", &e);
                                gf_fs_run(fs);
                                gf_fs_del(fs);
                            }
                        }
                    }
                }
            }
        }
    }
    unlink(movie_name);

    /* Preserve the reference target's exact bytes-to-source mapping. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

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