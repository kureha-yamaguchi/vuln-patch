#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t bytes[8192];
    size_t bits;
} BitWriter;

typedef struct {
    uint8_t *bytes;
    size_t size;
    size_t capacity;
} BoxWriter;

static void put_bits(BitWriter *w, unsigned count, uint64_t value)
{
    unsigned i;
    for (i = count; i; --i) {
        size_t bit = w->bits++;
        if (bit / 8 >= sizeof(w->bytes)) {
            w->bits = sizeof(w->bytes) * 8;
            return;
        }
        if ((value >> (i - 1)) & 1)
            w->bytes[bit / 8] |= (uint8_t)(0x80 >> (bit % 8));
    }
}

static void put_ue(BitWriter *w, unsigned value)
{
    unsigned bits = 0;
    unsigned code = value + 1;
    unsigned tmp = code;
    while (tmp) {
        ++bits;
        tmp >>= 1;
    }
    put_bits(w, bits - 1, 0);
    put_bits(w, bits, code);
}

static void rbsp_end(BitWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits % 8)
        put_bits(w, 1, 0);
}

static void profile_tier_level(BitWriter *w)
{
    put_bits(w, 2, 0);
    put_bits(w, 1, 0);
    put_bits(w, 5, 1);
    put_bits(w, 32, 0x60000000);
    put_bits(w, 48, 0x900000000000ULL);
    put_bits(w, 8, 93);
}

static size_t make_vps(uint8_t *out)
{
    BitWriter w = {{0}, 0};
    size_t n;
    put_bits(&w, 4, 0);
    put_bits(&w, 1, 1);
    put_bits(&w, 1, 1);
    put_bits(&w, 6, 0);
    put_bits(&w, 3, 0);
    put_bits(&w, 1, 1);
    put_bits(&w, 16, 0xffff);
    profile_tier_level(&w);
    put_bits(&w, 1, 0);
    put_ue(&w, 4);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 6, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    rbsp_end(&w);
    n = w.bits / 8;
    out[0] = 0x40;
    out[1] = 0x01;
    memcpy(out + 2, w.bytes, n);
    return n + 2;
}

static size_t make_sps(uint8_t *out)
{
    BitWriter w = {{0}, 0};
    size_t n;
    put_bits(&w, 4, 0);
    put_bits(&w, 3, 0);
    put_bits(&w, 1, 1);
    profile_tier_level(&w);
    put_ue(&w, 0);
    put_ue(&w, 1);
    put_ue(&w, 64);
    put_ue(&w, 64);
    put_bits(&w, 1, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 4);             /* eight-bit picture-order count */
    put_bits(&w, 1, 0);
    put_ue(&w, 4);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 3);
    put_ue(&w, 0);
    put_ue(&w, 3);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);        /* scaling lists */
    put_bits(&w, 1, 1);        /* AMP */
    put_bits(&w, 1, 0);        /* SAO */
    put_bits(&w, 1, 0);        /* PCM */
    put_ue(&w, 0);             /* no SPS short-term RPS */
    put_bits(&w, 1, 0);        /* no long-term pictures */
    put_bits(&w, 1, 0);        /* no temporal MVP */
    put_bits(&w, 1, 1);
    put_bits(&w, 1, 0);        /* no VUI */
    put_bits(&w, 1, 0);        /* no SPS extension */
    rbsp_end(&w);
    n = w.bits / 8;
    out[0] = 0x42;
    out[1] = 0x01;
    memcpy(out + 2, w.bytes, n);
    return n + 2;
}

static size_t make_pps(uint8_t *out)
{
    BitWriter w = {{0}, 0};
    size_t n;
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 3, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);             /* signed zero */
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_ue(&w, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 1);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    put_ue(&w, 0);
    put_bits(&w, 1, 0);
    put_bits(&w, 1, 0);
    rbsp_end(&w);
    n = w.bits / 8;
    out[0] = 0x44;
    out[1] = 0x01;
    memcpy(out + 2, w.bytes, n);
    return n + 2;
}

static size_t make_slice(uint8_t *out, const uint8_t *data, size_t size)
{
    BitWriter w = {{0}, 0};
    unsigned negative = size ? data[0] : 0;
    unsigned positive = size > 1 ? data[1] : 0;
    unsigned i;
    size_t n, tail;

    put_bits(&w, 1, 1);        /* first slice */
    put_ue(&w, 0);             /* PPS 0 */
    put_ue(&w, 1);             /* P slice */
    put_bits(&w, 8, 0);        /* picture-order count */
    put_bits(&w, 1, 0);        /* explicit short-term RPS */
    put_ue(&w, negative);      /* retain the entire fuzzed count range */
    put_ue(&w, positive);
    for (i = 0; i < negative + positive; ++i) {
        put_ue(&w, size > 2 ? (unsigned)(data[2 + (i % (size - 2))] & 3) : 0);
        put_bits(&w, 1, 1);    /* used_by_curr_pic */
    }
    put_bits(&w, 1, 0);        /* default reference indices */
    put_ue(&w, 0);             /* five_minus_max_num_merge_cand */
    put_ue(&w, 0);             /* slice_qp_delta: signed zero */
    put_bits(&w, 1, 1);        /* loop filter across slices */
    while (w.bits % 8)
        put_bits(&w, 1, w.bits % 8 == 1);

    n = w.bits / 8;
    out[0] = 0x02;             /* TRAIL_R */
    out[1] = 0x01;
    memcpy(out + 2, w.bytes, n);
    tail = size > 2 ? size - 2 : 0;
    if (tail > 4096)
        tail = 4096;
    if (tail)
        memcpy(out + 2 + n, data + 2, tail);
    return 2 + n + tail;
}

static void byte(BoxWriter *w, uint8_t v)
{
    if (w->size < w->capacity)
        w->bytes[w->size++] = v;
}

static void be16(BoxWriter *w, unsigned v)
{
    byte(w, (uint8_t)(v >> 8));
    byte(w, (uint8_t)v);
}

static void be32(BoxWriter *w, uint32_t v)
{
    byte(w, (uint8_t)(v >> 24));
    byte(w, (uint8_t)(v >> 16));
    byte(w, (uint8_t)(v >> 8));
    byte(w, (uint8_t)v);
}

static void raw(BoxWriter *w, const uint8_t *p, size_t n)
{
    if (n <= w->capacity - w->size) {
        memcpy(w->bytes + w->size, p, n);
        w->size += n;
    }
}

static void zeros(BoxWriter *w, size_t n)
{
    while (n--)
        byte(w, 0);
}

static void patch32(BoxWriter *w, size_t at, uint32_t v)
{
    if (at + 4 > w->size)
        return;
    w->bytes[at] = (uint8_t)(v >> 24);
    w->bytes[at + 1] = (uint8_t)(v >> 16);
    w->bytes[at + 2] = (uint8_t)(v >> 8);
    w->bytes[at + 3] = (uint8_t)v;
}

static size_t box(BoxWriter *w, const char *type)
{
    size_t at = w->size;
    be32(w, 0);
    raw(w, (const uint8_t *)type, 4);
    return at;
}

static void end_box(BoxWriter *w, size_t at)
{
    patch32(w, at, (uint32_t)(w->size - at));
}

static void matrix(BoxWriter *w)
{
    be32(w, 0x00010000);
    be32(w, 0);
    be32(w, 0);
    be32(w, 0);
    be32(w, 0x00010000);
    be32(w, 0);
    be32(w, 0);
    be32(w, 0);
    be32(w, 0x40000000);
}

static void hvcc_array(BoxWriter *w, uint8_t type,
                       const uint8_t *nal, size_t length)
{
    byte(w, (uint8_t)(0x80 | type));
    be16(w, 1);
    be16(w, (unsigned)length);
    raw(w, nal, length);
}

static void sample_nal(BoxWriter *w, const uint8_t *nal, size_t length)
{
    be32(w, (uint32_t)length);
    raw(w, nal, length);
}

static int make_mp4(const char *path, const uint8_t *data, size_t size)
{
    uint8_t vps[8192], sps[8192], pps[8192], slice[8192];
    size_t nv = make_vps(vps), ns = make_sps(sps);
    size_t np = make_pps(pps), nl = make_slice(slice, data, size);
    size_t at, moov, trak, mdia, minf, dinf, stbl, stsd, entry, hvcc;
    size_t stco_offset, mdat;
    uint32_t sample_size = (uint32_t)(nv + ns + np + nl + 16);
    BoxWriter w;
    FILE *fp;

    w.bytes = (uint8_t *)calloc(1, 65536);
    if (!w.bytes)
        return 0;
    w.size = 0;
    w.capacity = 65536;

    at = box(&w, "ftyp");
    raw(&w, (const uint8_t *)"iso6", 4);
    be32(&w, 0);
    raw(&w, (const uint8_t *)"iso6mp41iso2", 12);
    end_box(&w, at);

    moov = box(&w, "moov");
    at = box(&w, "mvhd");
    be32(&w, 0);
    zeros(&w, 8);
    be32(&w, 1000);
    be32(&w, 1000);
    be32(&w, 0x00010000);
    be16(&w, 0x0100);
    zeros(&w, 10);
    matrix(&w);
    zeros(&w, 24);
    be32(&w, 2);
    end_box(&w, at);

    trak = box(&w, "trak");
    at = box(&w, "tkhd");
    be32(&w, 7);
    zeros(&w, 8);
    be32(&w, 1);
    be32(&w, 0);
    be32(&w, 1000);
    zeros(&w, 8);
    zeros(&w, 8);
    matrix(&w);
    be32(&w, 64U << 16);
    be32(&w, 64U << 16);
    end_box(&w, at);

    mdia = box(&w, "mdia");
    at = box(&w, "mdhd");
    be32(&w, 0);
    zeros(&w, 8);
    be32(&w, 1000);
    be32(&w, 1000);
    be16(&w, 0x55c4);
    be16(&w, 0);
    end_box(&w, at);

    at = box(&w, "hdlr");
    be32(&w, 0);
    be32(&w, 0);
    raw(&w, (const uint8_t *)"vide", 4);
    zeros(&w, 12);
    raw(&w, (const uint8_t *)"VideoHandler", 13);
    end_box(&w, at);

    minf = box(&w, "minf");
    at = box(&w, "vmhd");
    be32(&w, 1);
    zeros(&w, 8);
    end_box(&w, at);

    dinf = box(&w, "dinf");
    at = box(&w, "dref");
    be32(&w, 0);
    be32(&w, 1);
    {
        size_t url = box(&w, "url ");
        be32(&w, 1);
        end_box(&w, url);
    }
    end_box(&w, at);
    end_box(&w, dinf);

    stbl = box(&w, "stbl");
    stsd = box(&w, "stsd");
    be32(&w, 0);
    be32(&w, 1);
    entry = box(&w, "hvc1");
    zeros(&w, 6);
    be16(&w, 1);
    zeros(&w, 16);
    be16(&w, 64);
    be16(&w, 64);
    be32(&w, 0x00480000);
    be32(&w, 0x00480000);
    be32(&w, 0);
    be16(&w, 1);
    zeros(&w, 32);
    be16(&w, 0x0018);
    be16(&w, 0xffff);

    hvcc = box(&w, "hvcC");
    {
        static const uint8_t header[23] = {
            1, 1, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0,
            93, 0xf0, 0, 0xfc, 0xfd, 0xf8, 0xf8, 0, 0, 0x0f, 3
        };
        raw(&w, header, sizeof(header));
    }
    hvcc_array(&w, 32, vps, nv);
    hvcc_array(&w, 33, sps, ns);
    hvcc_array(&w, 34, pps, np);
    end_box(&w, hvcc);
    end_box(&w, entry);
    end_box(&w, stsd);

    at = box(&w, "stts");
    be32(&w, 0);
    be32(&w, 1);
    be32(&w, 1);
    be32(&w, 1000);
    end_box(&w, at);

    at = box(&w, "stsc");
    be32(&w, 0);
    be32(&w, 1);
    be32(&w, 1);
    be32(&w, 1);
    be32(&w, 1);
    end_box(&w, at);

    at = box(&w, "stsz");
    be32(&w, 0);
    be32(&w, 0);
    be32(&w, 1);
    be32(&w, sample_size);
    end_box(&w, at);

    at = box(&w, "stco");
    be32(&w, 0);
    be32(&w, 1);
    stco_offset = w.size;
    be32(&w, 0);
    end_box(&w, at);
    end_box(&w, stbl);
    end_box(&w, minf);
    end_box(&w, mdia);
    end_box(&w, trak);
    end_box(&w, moov);

    mdat = box(&w, "mdat");
    patch32(&w, stco_offset, (uint32_t)w.size);
    sample_nal(&w, vps, nv);
    sample_nal(&w, sps, ns);
    sample_nal(&w, pps, np);
    sample_nal(&w, slice, nl);
    end_box(&w, mdat);

    fp = fopen(path, "wb");
    if (fp) {
        fwrite(w.bytes, 1, w.size, fp);
        fclose(fp);
    }
    free(w.bytes);
    return fp != NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256], mp4name[256], xmlname[256], cryptfilter[512];
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    snprintf(mp4name, sizeof(mp4name), "/tmp/libfuzzer.%d.mp4", getpid());
    snprintf(xmlname, sizeof(xmlname), "/tmp/libfuzzer.%d.xml", getpid());

    /* Keep the recorded input's source-file mapping unchanged. */
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* Exercise HEVC sample encryption before the original inspect route. */
    if (make_mp4(mp4name, data, size)) {
        fp = fopen(xmlname, "wb");
        if (fp) {
            static const char config[] =
                "<GPACDRM type=\"CENC AES-CTR\">\n"
                "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
                "first_IV=\"0x0000000000000000\" scheme_type=\"cenc\">\n"
                "<key KID=\"0x00112233445566778899aabbccddeeff\" "
                "value=\"0x00112233445566778899aabbccddeeff\"/>\n"
                "</CrypTrack>\n</GPACDRM>\n";
            fwrite(config, 1, sizeof(config) - 1, fp);
            fclose(fp);

            snprintf(cryptfilter, sizeof(cryptfilter),
                     "cecrypt:cfile=%s", xmlname);
            fs = gf_fs_new_defaults(0);
            if (fs) {
                gf_fs_load_source(fs, mp4name, NULL, NULL, &e);
                gf_fs_load_filter(fs, cryptfilter, &e);
                gf_fs_load_filter(fs, "inspect", &e);
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
        }
    }

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(xmlname);
    unlink(mp4name);
    unlink(filename);
    return 0;
}