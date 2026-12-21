#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

typedef struct {
    uint8_t bytes[4096];
    size_t bits;
    int bad;
} BitWriter;

typedef struct {
    uint8_t bytes[32768];
    size_t len;
    int bad;
} BoxWriter;

static void put_bits(BitWriter *w, uint32_t value, unsigned count)
{
    unsigned i;
    if (w->bad || count > 32 || w->bits + count > sizeof(w->bytes) * 8) {
        w->bad = 1;
        return;
    }
    for (i = count; i; --i) {
        size_t bit = w->bits++;
        if ((value >> (i - 1)) & 1U)
            w->bytes[bit / 8] |= (uint8_t)(0x80U >> (bit % 8));
    }
}

static void put_ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1)
        ++width;
    put_bits(w, 0, width - 1);
    put_bits(w, code, width);
}

static void put_se(BitWriter *w, int value)
{
    put_ue(w, value <= 0 ? (uint32_t)(-2 * value)
                         : (uint32_t)(2 * value - 1));
}

static void trailing_bits(BitWriter *w)
{
    put_bits(w, 1, 1);
    while (w->bits & 7)
        put_bits(w, 0, 1);
}

static void nal_header(BitWriter *w, unsigned type)
{
    put_bits(w, type << 1, 8);
    put_bits(w, 1, 8);
}

static void profile_tier_level(BitWriter *w)
{
    put_bits(w, 1, 8);
    put_bits(w, 0x60000000U, 32);
    put_bits(w, 0, 32);
    put_bits(w, 0, 16);
    put_bits(w, 90, 8);
}

static void make_vps(BitWriter *w)
{
    nal_header(w, 32);
    put_bits(w, 0, 4);
    put_bits(w, 1, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 6);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    put_bits(w, 0xffff, 16);
    profile_tier_level(w);
    put_bits(w, 1, 1);
    put_ue(w, 4);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 6);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    trailing_bits(w);
}

static void make_sps(BitWriter *w)
{
    nal_header(w, 33);
    put_bits(w, 0, 4);
    put_bits(w, 0, 3);
    put_bits(w, 1, 1);
    profile_tier_level(w);
    put_ue(w, 0);
    put_ue(w, 1);
    put_ue(w, 64);
    put_ue(w, 64);
    put_bits(w, 0, 1);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 4);
    put_bits(w, 1, 1);
    put_ue(w, 4);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 3);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    trailing_bits(w);
}

static void make_pps(BitWriter *w)
{
    nal_header(w, 34);
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 3);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_ue(w, 0);
    put_ue(w, 0);
    put_se(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_se(w, 0);
    put_se(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 1, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    put_ue(w, 0);
    put_bits(w, 0, 1);
    put_bits(w, 0, 1);
    trailing_bits(w);
}

static void make_slice(BitWriter *w, const uint8_t *data, size_t size)
{
    unsigned negative = data[0];
    unsigned positive = data[1];
    unsigned i;

    nal_header(w, 1);
    put_bits(w, 1, 1);
    put_ue(w, 0);
    put_ue(w, 1);
    put_bits(w, size > 2 ? data[2] : 0, 8);

    /* Exercise both full eight-bit count ranges, without reducing them
       to the size of the parser's fixed reference-picture arrays. */
    put_ue(w, negative);
    put_ue(w, positive);
    for (i = 0; i < negative + positive; ++i) {
        unsigned used = size > 3
            ? (data[3 + (i / 8) % (size - 3)] >> (i % 8)) & 1U
            : 1U;
        put_ue(w, 0);
        put_bits(w, used, 1);
    }

    put_bits(w, 0, 1);
    put_ue(w, 0);
    put_se(w, 0);
    put_bits(w, 1, 1);
    trailing_bits(w);

    /* Keep mutations of the remainder in the sample, too. */
    for (i = 2; i < size && i < 512; ++i)
        put_bits(w, data[i], 8);
}

static size_t escape_nal(const BitWriter *w, uint8_t *out, size_t capacity)
{
    size_t i, len = (w->bits + 7) / 8, written = 0;
    unsigned zeros = 0;

    if (w->bad || len < 2 || len > capacity)
        return 0;
    out[written++] = w->bytes[0];
    out[written++] = w->bytes[1];
    for (i = 2; i < len; ++i) {
        uint8_t byte = w->bytes[i];
        if (zeros == 2 && byte <= 3) {
            if (written == capacity)
                return 0;
            out[written++] = 3;
            zeros = 0;
        }
        if (written == capacity)
            return 0;
        out[written++] = byte;
        zeros = byte == 0 ? zeros + 1 : 0;
        if (zeros > 2)
            zeros = 2;
    }
    return written;
}

static void bytes(BoxWriter *w, const void *source, size_t count)
{
    if (w->bad || count > sizeof(w->bytes) - w->len) {
        w->bad = 1;
        return;
    }
    memcpy(w->bytes + w->len, source, count);
    w->len += count;
}

static void be16(BoxWriter *w, uint32_t value)
{
    uint8_t b[2] = { (uint8_t)(value >> 8), (uint8_t)value };
    bytes(w, b, sizeof(b));
}

static void be32(BoxWriter *w, uint32_t value)
{
    uint8_t b[4] = {
        (uint8_t)(value >> 24), (uint8_t)(value >> 16),
        (uint8_t)(value >> 8), (uint8_t)value
    };
    bytes(w, b, sizeof(b));
}

static void zeros(BoxWriter *w, size_t count)
{
    static const uint8_t empty[128] = { 0 };
    while (count) {
        size_t n = count < sizeof(empty) ? count : sizeof(empty);
        bytes(w, empty, n);
        count -= n;
    }
}

static void patch32(BoxWriter *w, size_t offset, uint32_t value)
{
    if (offset + 4 > w->len) {
        w->bad = 1;
        return;
    }
    w->bytes[offset] = (uint8_t)(value >> 24);
    w->bytes[offset + 1] = (uint8_t)(value >> 16);
    w->bytes[offset + 2] = (uint8_t)(value >> 8);
    w->bytes[offset + 3] = (uint8_t)value;
}

static size_t box(BoxWriter *w, const char type[4])
{
    size_t start = w->len;
    be32(w, 0);
    bytes(w, type, 4);
    return start;
}

static void end_box(BoxWriter *w, size_t start)
{
    if (w->len - start > UINT32_MAX)
        w->bad = 1;
    else
        patch32(w, start, (uint32_t)(w->len - start));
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

static void parameter_array(BoxWriter *w, unsigned type,
                            const uint8_t *nal, size_t length)
{
    uint8_t header = (uint8_t)(0x80 | type);
    bytes(w, &header, 1);
    be16(w, 1);
    be16(w, (uint32_t)length);
    bytes(w, nal, length);
}

static int make_mp4(BoxWriter *w,
                    const uint8_t *vps, size_t nv,
                    const uint8_t *sps, size_t ns,
                    const uint8_t *pps, size_t np,
                    const uint8_t *slice, size_t nl)
{
    size_t ftyp, moov, trak, mdia, minf, dinf, dref, stbl;
    size_t stsd, entry, hvcc, stts, stsc, stsz, stco, mdat;
    size_t offset_patch;
    unsigned i;
    const uint8_t *nals[4] = { vps, sps, pps, slice };
    size_t lengths[4] = { nv, ns, np, nl };
    uint32_t sample_size = 0;

    for (i = 0; i < 4; ++i) {
        if (lengths[i] > UINT32_MAX - sample_size - 4)
            return 0;
        sample_size += (uint32_t)lengths[i] + 4;
    }

    ftyp = box(w, "ftyp");
    bytes(w, "iso6", 4);
    be32(w, 0);
    bytes(w, "iso6isommp41", 12);
    end_box(w, ftyp);

    moov = box(w, "moov");
    {
        size_t mvhd = box(w, "mvhd");
        be32(w, 0);
        be32(w, 0);
        be32(w, 0);
        be32(w, 1000);
        be32(w, 34);
        be32(w, 0x00010000);
        be16(w, 0x0100);
        zeros(w, 10);
        matrix(w);
        zeros(w, 24);
        be32(w, 2);
        end_box(w, mvhd);
    }
    trak = box(w, "trak");
    {
        size_t tkhd = box(w, "tkhd");
        be32(w, 7);
        be32(w, 0);
        be32(w, 0);
        be32(w, 1);
        be32(w, 0);
        be32(w, 3000);
        zeros(w, 8);
        be16(w, 0);
        be16(w, 0);
        be16(w, 0);
        be16(w, 0);
        matrix(w);
        be32(w, 64U << 16);
        be32(w, 64U << 16);
        end_box(w, tkhd);
    }
    mdia = box(w, "mdia");
    {
        size_t mdhd = box(w, "mdhd");
        be32(w, 0);
        be32(w, 0);
        be32(w, 0);
        be32(w, 90000);
        be32(w, 3000);
        be16(w, 0x55c4);
        be16(w, 0);
        end_box(w, mdhd);
    }
    {
        size_t hdlr = box(w, "hdlr");
        be32(w, 0);
        be32(w, 0);
        bytes(w, "vide", 4);
        zeros(w, 12);
        bytes(w, "HEVC", 5);
        end_box(w, hdlr);
    }
    minf = box(w, "minf");
    {
        size_t vmhd = box(w, "vmhd");
        be32(w, 1);
        zeros(w, 8);
        end_box(w, vmhd);
    }
    dinf = box(w, "dinf");
    dref = box(w, "dref");
    be32(w, 0);
    be32(w, 1);
    {
        size_t url = box(w, "url ");
        be32(w, 1);
        end_box(w, url);
    }
    end_box(w, dref);
    end_box(w, dinf);

    stbl = box(w, "stbl");
    stsd = box(w, "stsd");
    be32(w, 0);
    be32(w, 1);
    entry = box(w, "hvc1");
    zeros(w, 6);
    be16(w, 1);
    zeros(w, 16);
    be16(w, 64);
    be16(w, 64);
    be32(w, 0x00480000);
    be32(w, 0x00480000);
    be32(w, 0);
    be16(w, 1);
    zeros(w, 32);
    be16(w, 0x18);
    be16(w, 0xffff);
    hvcc = box(w, "hvcC");
    {
        const uint8_t header[] = {
            1, 1, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            90, 0xf0, 0, 0xfc, 0xfd, 0xf8, 0xf8,
            0, 0, 0x0f, 3
        };
        bytes(w, header, sizeof(header));
    }
    parameter_array(w, 32, vps, nv);
    parameter_array(w, 33, sps, ns);
    parameter_array(w, 34, pps, np);
    end_box(w, hvcc);
    end_box(w, entry);
    end_box(w, stsd);

    stts = box(w, "stts");
    be32(w, 0);
    be32(w, 1);
    be32(w, 1);
    be32(w, 3000);
    end_box(w, stts);

    stsc = box(w, "stsc");
    be32(w, 0);
    be32(w, 1);
    be32(w, 1);
    be32(w, 1);
    be32(w, 1);
    end_box(w, stsc);

    stsz = box(w, "stsz");
    be32(w, 0);
    be32(w, 0);
    be32(w, 1);
    be32(w, sample_size);
    end_box(w, stsz);

    stco = box(w, "stco");
    be32(w, 0);
    be32(w, 1);
    offset_patch = w->len;
    be32(w, 0);
    end_box(w, stco);

    end_box(w, stbl);
    end_box(w, minf);
    end_box(w, mdia);
    end_box(w, trak);
    end_box(w, moov);

    mdat = box(w, "mdat");
    patch32(w, offset_patch, (uint32_t)w->len);
    for (i = 0; i < 4; ++i) {
        be32(w, (uint32_t)lengths[i]);
        bytes(w, nals[i], lengths[i]);
    }
    end_box(w, mdat);
    return !w->bad;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256], mp4name[256], xmlname[256];
    GF_Err e;
    GF_FilterSession *fs;
    FILE *fp;

    if (size < 2 || size > 1024 * 1024)
        return 0;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(mp4name, "/tmp/libfuzzer.%d.cenc.mp4", getpid());
    sprintf(xmlname, "/tmp/libfuzzer.%d.cenc.xml", getpid());

    /*
     * First exercise the HEVC sample through CENC encryption. This is a
     * separate session so the original inspect route cannot crash before
     * the encryption filter has processed the constructed sample.
     */
    {
        BitWriter rbsp[4] = { { { 0 }, 0, 0 } };
        uint8_t nal[4][4096];
        size_t n[4];
        BoxWriter *mp4 = (BoxWriter *)calloc(1, sizeof(*mp4));

        if (mp4) {
            make_vps(&rbsp[0]);
            make_sps(&rbsp[1]);
            make_pps(&rbsp[2]);
            make_slice(&rbsp[3], data, size);

            n[0] = escape_nal(&rbsp[0], nal[0], sizeof(nal[0]));
            n[1] = escape_nal(&rbsp[1], nal[1], sizeof(nal[1]));
            n[2] = escape_nal(&rbsp[2], nal[2], sizeof(nal[2]));
            n[3] = escape_nal(&rbsp[3], nal[3], sizeof(nal[3]));

            if (n[0] && n[1] && n[2] && n[3] &&
                make_mp4(mp4, nal[0], n[0], nal[1], n[1],
                         nal[2], n[2], nal[3], n[3])) {
                FILE *config = fopen(xmlname, "wb");
                fp = fopen(mp4name, "wb");
                if (config && fp) {
                    static const char drm[] =
                        "<?xml version=\"1.0\"?>\n"
                        "<GPACDRM type=\"CENC AES-CTR\">\n"
                        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
                        "IV_size=\"8\" first_IV=\"0x0000000000000000\" "
                        "key=\"0x00112233445566778899AABBCCDDEEFF\" "
                        "KID=\"0x00112233445566778899AABBCCDDEEFF\"/>\n"
                        "</GPACDRM>\n";
                    char crypt_filter[512];
                    fwrite(drm, 1, sizeof(drm) - 1, config);
                    fwrite(mp4->bytes, 1, mp4->len, fp);
                    fclose(config);
                    fclose(fp);
                    config = NULL;
                    fp = NULL;

                    fs = gf_fs_new_defaults(0);
                    if (fs) {
                        sprintf(crypt_filter, "cecrypt:cfile=%s", xmlname);
                        gf_fs_load_source(fs, mp4name, NULL, NULL, &e);
                        gf_fs_load_filter(fs, crypt_filter, &e);
                        gf_fs_load_filter(fs, "inspect", &e);
                        gf_fs_run(fs);
                        gf_fs_del(fs);
                    }
                }
                if (config)
                    fclose(config);
                if (fp)
                    fclose(fp);
            }
            free(mp4);
        }
    }
    unlink(mp4name);
    unlink(xmlname);

    /* Preserve the reference target's exact bytes-to-source mapping. */
    fp = fopen(filename, "wb");
    if (!fp)
        return 0;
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