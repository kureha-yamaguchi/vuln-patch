#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *p;
    size_t n;
    size_t cap;
    int failed;
} Buffer;

static void bytes(Buffer *b, const void *src, size_t n)
{
    if (b->failed || n > b->cap - b->n) {
        b->failed = 1;
        return;
    }
    memcpy(b->p + b->n, src, n);
    b->n += n;
}

static void byte(Buffer *b, uint8_t v)
{
    bytes(b, &v, 1);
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

static size_t begin_box(Buffer *b, const char type[4])
{
    size_t at = b->n;
    be32(b, 0);
    bytes(b, type, 4);
    return at;
}

static void end_box(Buffer *b, size_t at)
{
    uint32_t length;
    if (b->failed || at > b->n || b->n - at > UINT32_MAX) {
        b->failed = 1;
        return;
    }
    length = (uint32_t)(b->n - at);
    b->p[at] = (uint8_t)(length >> 24);
    b->p[at + 1] = (uint8_t)(length >> 16);
    b->p[at + 2] = (uint8_t)(length >> 8);
    b->p[at + 3] = (uint8_t)length;
}

static void zeros(Buffer *b, size_t count)
{
    while (count--) byte(b, 0);
}

static void matrix(Buffer *b)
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

static void sample_nal(Buffer *b, const uint8_t *nal, size_t length)
{
    be32(b, (uint32_t)length);
    bytes(b, nal, length);
}

static void write_bit(Buffer *b, unsigned *bitpos, unsigned value)
{
    if (*bitpos == 0) byte(b, 0);
    if (!b->failed && value)
        b->p[b->n - 1] |= (uint8_t)(0x80u >> *bitpos);
    *bitpos = (*bitpos + 1) & 7u;
}

static void write_bits(Buffer *b, unsigned *bitpos, unsigned value,
                       unsigned count)
{
    while (count--)
        write_bit(b, bitpos, (value >> count) & 1u);
}

static void write_ue(Buffer *b, unsigned *bitpos, unsigned value)
{
    unsigned code = value + 1;
    unsigned width = 0;
    unsigned t = code;
    while (t) {
        ++width;
        t >>= 1;
    }
    for (t = 1; t < width; ++t) write_bit(b, bitpos, 0);
    write_bits(b, bitpos, code, width);
}

/*
 * The configuration NALs are fixed; the two unrestricted Exp-Golomb
 * short-term RPS counts and the rest of the slice come from the input.
 */
static const uint8_t vps[] = {
    0x40,0x01,0x0c,0x01,0xff,0xff,0x01,0x60,0x00,0x00,0x03,0x00,
    0x90,0x00,0x00,0x03,0x00,0x00,0x03,0x00,0x5d,0x99,0x98,0x09
};
static const uint8_t sps[] = {
    0x42,0x01,0x01,0x01,0x60,0x00,0x00,0x03,0x00,0x90,0x00,0x00,
    0x03,0x00,0x00,0x03,0x00,0x5d,0xa0,0x02,0x80,0x80,0x2d,0x16,
    0x59,0x59,0xa4,0x93,0x2b,0x80,0x80,0x80,0xa0,0x00,0x00,0x03,
    0x00,0x20,0x00,0x00,0x03,0x00,0x21
};
static const uint8_t pps[] = {
    0x44,0x01,0xc0,0xf1,0x83,0x19,0x60
};

static void hvcc_array(Buffer *b, uint8_t type,
                       const uint8_t *nal, size_t length)
{
    byte(b, (uint8_t)(0x80 | type));
    be16(b, 1);
    be16(b, (uint32_t)length);
    bytes(b, nal, length);
}

static int make_mp4(Buffer *b, const uint8_t *data, size_t size)
{
    Buffer slice;
    unsigned bitpos = 0;
    unsigned neg, pos, i;
    uint32_t sample_offset, sample_size;
    size_t box, moov, trak, mdia, minf, dinf, dref, stbl, stsd, entry;

    if (size < 3 || size > 65536) return 0;

    slice.p = (uint8_t *)malloc(size + 1024);
    if (!slice.p) return 0;
    slice.n = 0;
    slice.cap = size + 1024;
    slice.failed = 0;

    neg = data[0];
    pos = data[1];
    byte(&slice, 0x02); /* TRAIL_R */
    byte(&slice, 0x01);
    write_bit(&slice, &bitpos, 1);       /* first_slice_segment_in_pic_flag */
    write_ue(&slice, &bitpos, 0);        /* slice_pic_parameter_set_id */
    write_ue(&slice, &bitpos, 1);        /* P slice */
    write_bits(&slice, &bitpos, data[2], 8);
    write_bit(&slice, &bitpos, 0);       /* explicit short-term RPS */
    write_ue(&slice, &bitpos, neg);
    write_ue(&slice, &bitpos, pos);
    for (i = 0; i < neg + pos; ++i) {
        write_ue(&slice, &bitpos, 0);
        write_bit(&slice, &bitpos, (data[i % size] >> (i & 7)) & 1u);
    }
    if (bitpos) write_bit(&slice, &bitpos, 1);
    while (bitpos) write_bit(&slice, &bitpos, 0);
    bytes(&slice, data, size);
    if (slice.failed) {
        free(slice.p);
        return 0;
    }

    box = begin_box(b, "ftyp");
    bytes(b, "isom", 4);
    be32(b, 0x200);
    bytes(b, "isomiso6mp41", 12);
    end_box(b, box);

    box = begin_box(b, "mdat");
    sample_offset = (uint32_t)b->n;
    sample_nal(b, vps, sizeof(vps));
    sample_nal(b, sps, sizeof(sps));
    sample_nal(b, pps, sizeof(pps));
    sample_nal(b, slice.p, slice.n);
    sample_size = (uint32_t)(b->n - sample_offset);
    end_box(b, box);
    free(slice.p);

    moov = begin_box(b, "moov");
    box = begin_box(b, "mvhd");
    be32(b, 0);
    zeros(b, 8);
    be32(b, 1000);
    be32(b, 1000);
    be32(b, 0x00010000);
    be16(b, 0x0100);
    zeros(b, 10);
    matrix(b);
    zeros(b, 24);
    be32(b, 2);
    end_box(b, box);

    trak = begin_box(b, "trak");
    box = begin_box(b, "tkhd");
    be32(b, 7);
    zeros(b, 8);
    be32(b, 1);
    be32(b, 0);
    be32(b, 1000);
    zeros(b, 8);
    be16(b, 0);
    be16(b, 0);
    be16(b, 0);
    be16(b, 0);
    matrix(b);
    be32(b, 128u << 16);
    be32(b, 128u << 16);
    end_box(b, box);

    mdia = begin_box(b, "mdia");
    box = begin_box(b, "mdhd");
    be32(b, 0);
    zeros(b, 8);
    be32(b, 1000);
    be32(b, 1000);
    be16(b, 0x55c4);
    be16(b, 0);
    end_box(b, box);

    box = begin_box(b, "hdlr");
    be32(b, 0);
    be32(b, 0);
    bytes(b, "vide", 4);
    zeros(b, 12);
    bytes(b, "HEVC", 5);
    end_box(b, box);

    minf = begin_box(b, "minf");
    box = begin_box(b, "vmhd");
    be32(b, 1);
    zeros(b, 8);
    end_box(b, box);

    dinf = begin_box(b, "dinf");
    dref = begin_box(b, "dref");
    be32(b, 0);
    be32(b, 1);
    box = begin_box(b, "url ");
    be32(b, 1);
    end_box(b, box);
    end_box(b, dref);
    end_box(b, dinf);

    stbl = begin_box(b, "stbl");
    stsd = begin_box(b, "stsd");
    be32(b, 0);
    be32(b, 1);
    entry = begin_box(b, "hvc1");
    zeros(b, 6);
    be16(b, 1);
    zeros(b, 16);
    be16(b, 128);
    be16(b, 128);
    be32(b, 0x00480000);
    be32(b, 0x00480000);
    be32(b, 0);
    be16(b, 1);
    zeros(b, 32);
    be16(b, 0x0018);
    be16(b, 0xffff);

    box = begin_box(b, "hvcC");
    byte(b, 1);
    byte(b, 1);
    be32(b, 0x60000000);
    zeros(b, 6);
    byte(b, 0x5d);
    be16(b, 0xf000);
    byte(b, 0xfc);
    byte(b, 0xfd);
    byte(b, 0xf8);
    byte(b, 0xf8);
    be16(b, 0);
    byte(b, 0x0f); /* four-byte NAL lengths */
    byte(b, 3);
    hvcc_array(b, 32, vps, sizeof(vps));
    hvcc_array(b, 33, sps, sizeof(sps));
    hvcc_array(b, 34, pps, sizeof(pps));
    end_box(b, box);
    end_box(b, entry);
    end_box(b, stsd);

    box = begin_box(b, "stts");
    be32(b, 0);
    be32(b, 1);
    be32(b, 1);
    be32(b, 1000);
    end_box(b, box);

    box = begin_box(b, "stsc");
    be32(b, 0);
    be32(b, 1);
    be32(b, 1);
    be32(b, 1);
    be32(b, 1);
    end_box(b, box);

    box = begin_box(b, "stsz");
    be32(b, 0);
    be32(b, 0);
    be32(b, 1);
    be32(b, sample_size);
    end_box(b, box);

    box = begin_box(b, "stco");
    be32(b, 0);
    be32(b, 1);
    be32(b, sample_offset);
    end_box(b, box);

    box = begin_box(b, "stss");
    be32(b, 0);
    be32(b, 1);
    be32(b, 1);
    end_box(b, box);
    end_box(b, stbl);
    end_box(b, minf);
    end_box(b, mdia);
    end_box(b, trak);
    end_box(b, moov);
    return !b->failed;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256], variant[256], config[256], crypt_filter[512];
    Buffer mp4;
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;

    if (size < 3 || size > 65536) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(variant, "/tmp/libfuzzer.%d.cenc.mp4", getpid());
    sprintf(config, "/tmp/libfuzzer.%d.cenc.xml", getpid());

    /* Preserve the reference target's exact bytes-to-source mapping. */
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    mp4.p = (uint8_t *)malloc(size + 16384);
    if (mp4.p) {
        mp4.n = 0;
        mp4.cap = size + 16384;
        mp4.failed = 0;

        if (make_mp4(&mp4, data, size)) {
            fp = fopen(variant, "wb");
            if (fp) {
                int written = fwrite(mp4.p, 1, mp4.n, fp) == mp4.n;
                fclose(fp);

                if (written) {
                    fp = fopen(config, "wb");
                    if (fp) {
                        fputs(
                            "<GPACDRM type=\"CENC AES-CTR\">\n"
                            " <CrypTrack trackID=\"1\" IsEncrypted=\"1\""
                            " IV_size=\"8\""
                            " first_IV=\"0x0000000000000000\">\n"
                            "  <key"
                            " KID=\"0x00112233445566778899aabbccddeeff\""
                            " value=\"0x00112233445566778899aabbccddeeff\"/>\n"
                            " </CrypTrack>\n"
                            "</GPACDRM>\n", fp);
                        fclose(fp);

                        /* Exercise HEVC CENC clear-byte calculation first.
                           This sink does not request inspect's full bit dump. */
                        fs = gf_fs_new_defaults(0);
                        if (fs) {
                            gf_fs_load_source(fs, variant, NULL, NULL, &e);
                            snprintf(crypt_filter, sizeof(crypt_filter),
                                     "cecrypt:cfile=%s", config);
                            gf_fs_load_filter(fs, crypt_filter, &e);
                            gf_fs_load_filter(fs, "inspect:deep", &e);
                            gf_fs_run(fs);
                            gf_fs_del(fs);
                        }
                    }
                }
            }
        }
        free(mp4.p);
    }

    unlink(variant);
    unlink(config);

    /* Keep the recorded PoC valid as an anchor, without re-encoding it. */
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