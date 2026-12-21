#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MP4_CAP 32768
#define NAL_CAP 4096

typedef struct {
    uint8_t b[MP4_CAP];
    size_t n;
    int failed;
} MP4;

typedef struct {
    uint8_t b[NAL_CAP];
    size_t bits;
    int failed;
} Bits;

static void byte(MP4 *m, unsigned v)
{
    if (m->n >= MP4_CAP) {
        m->failed = 1;
        return;
    }
    m->b[m->n++] = (uint8_t)v;
}

static void be16(MP4 *m, unsigned v)
{
    byte(m, v >> 8);
    byte(m, v);
}

static void be32(MP4 *m, uint32_t v)
{
    byte(m, v >> 24);
    byte(m, v >> 16);
    byte(m, v >> 8);
    byte(m, v);
}

static void zeros(MP4 *m, size_t n)
{
    while (n--) byte(m, 0);
}

static void bytes(MP4 *m, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) byte(m, p[i]);
}

static size_t box(MP4 *m, const char name[4])
{
    size_t at = m->n;
    be32(m, 0);
    bytes(m, (const uint8_t *)name, 4);
    return at;
}

static void patch32(MP4 *m, size_t at, uint32_t v)
{
    if (at + 4 > m->n) {
        m->failed = 1;
        return;
    }
    m->b[at] = (uint8_t)(v >> 24);
    m->b[at + 1] = (uint8_t)(v >> 16);
    m->b[at + 2] = (uint8_t)(v >> 8);
    m->b[at + 3] = (uint8_t)v;
}

static void endbox(MP4 *m, size_t at)
{
    if (m->n - at > UINT32_MAX) m->failed = 1;
    else patch32(m, at, (uint32_t)(m->n - at));
}

static void bit(Bits *b, unsigned v)
{
    size_t pos = b->bits++;
    if (pos / 8 >= NAL_CAP) {
        b->failed = 1;
        return;
    }
    if (v & 1) b->b[pos / 8] |= (uint8_t)(0x80u >> (pos & 7));
}

static void bits(Bits *b, uint64_t v, unsigned n)
{
    while (n--) bit(b, (unsigned)(v >> n));
}

static void ue(Bits *b, unsigned v)
{
    uint64_t code = (uint64_t)v + 1;
    unsigned n = 0, i;
    for (i = 1; ((uint64_t)1 << i) <= code; i++) n++;
    for (i = 0; i < n; i++) bit(b, 0);
    bits(b, code, n + 1);
}

static void trailing(Bits *b)
{
    bit(b, 1);
    while (b->bits & 7) bit(b, 0);
}

static size_t nal_size(const Bits *b)
{
    return (b->bits + 7) / 8;
}

static void ptl(Bits *b)
{
    bits(b, 1, 8);             /* profile space, tier, profile_idc */
    bits(b, 0x60000000u, 32);  /* profile compatibility */
    bits(b, 0, 48);            /* constraint flags */
    bits(b, 120, 8);           /* level */
}

static void make_vps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4001, 16);
    bits(b, 0, 4);
    bit(b, 1);
    bit(b, 1);
    bits(b, 0, 6);
    bits(b, 0, 3);
    bit(b, 1);
    bits(b, 0xffff, 16);
    ptl(b);
    bit(b, 0);
    ue(b, 4);
    ue(b, 0);
    ue(b, 0);
    bits(b, 0, 6);
    ue(b, 0);
    bit(b, 0);
    bit(b, 0);
    trailing(b);
}

static void make_sps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4201, 16);
    bits(b, 0, 4);
    bits(b, 0, 3);
    bit(b, 1);
    ptl(b);
    ue(b, 0); /* SPS ID */
    ue(b, 1); /* chroma format */
    ue(b, 64);
    ue(b, 64);
    bit(b, 0); /* conformance window */
    ue(b, 0);
    ue(b, 0);
    ue(b, 4); /* eight-bit picture-order count */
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
    bit(b, 0); /* scaling list */
    bit(b, 0); /* AMP */
    bit(b, 0); /* SAO */
    bit(b, 0); /* PCM */
    ue(b, 0);  /* RPS is supplied by the slice */
    bit(b, 0); /* long-term references */
    bit(b, 0); /* temporal MVP */
    bit(b, 0); /* strong intra smoothing */
    bit(b, 0); /* VUI */
    bit(b, 0); /* SPS extension */
    trailing(b);
}

static void make_pps(Bits *b)
{
    memset(b, 0, sizeof(*b));
    bits(b, 0x4401, 16);
    ue(b, 0);
    ue(b, 0);
    bit(b, 0); /* dependent slice segments */
    bit(b, 0); /* output flag */
    bits(b, 0, 3);
    bit(b, 0); /* sign-data hiding */
    bit(b, 0); /* CABAC initialization */
    ue(b, 0);
    ue(b, 0);
    ue(b, 0); /* init_qp_minus26, signed zero */
    bit(b, 0);
    bit(b, 0);
    bit(b, 0);
    ue(b, 0); /* cb offset, signed zero */
    ue(b, 0); /* cr offset, signed zero */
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
    trailing(b);
}

static void make_slice(Bits *b, unsigned negative, unsigned positive,
                       unsigned poc, const uint8_t *data, size_t size)
{
    unsigned i;
    memset(b, 0, sizeof(*b));
    bits(b, 0x0201, 16); /* TRAIL_R */
    bit(b, 1);           /* first slice */
    ue(b, 0);            /* PPS ID */
    ue(b, 1);            /* P slice */
    bits(b, poc, 8);

    /* Neither RPS count is clamped to the fixed HEVC RPS array size. */
    ue(b, negative);
    ue(b, positive);
    for (i = 0; i < negative; i++) {
        ue(b, size ? data[i % size] & 3u : 0);
        bit(b, 1);
    }
    for (i = 0; i < positive; i++) {
        ue(b, size ? data[(i + 3) % size] & 3u : 0);
        bit(b, 1);
    }
    bit(b, 0); /* default active-reference count */
    ue(b, 0);  /* five_minus_max_num_merge_cand */
    ue(b, 0);  /* slice_qp_delta, signed zero */
    trailing(b);
}

static void config_nal(MP4 *m, unsigned type, const Bits *b)
{
    size_t n = nal_size(b);
    byte(m, 0x80 | type);
    be16(m, 1);
    be16(m, (unsigned)n);
    bytes(m, b->b, n);
}

static void sample_nal(MP4 *m, const Bits *b)
{
    size_t n = nal_size(b);
    be32(m, (uint32_t)n);
    bytes(m, b->b, n);
}

static int make_mp4(MP4 *m, const Bits *vps, const Bits *sps,
                    const Bits *pps, const Bits *slice)
{
    size_t a, stco_offset, sample_size_offset, sample_start, sample_end;
    static const uint8_t matrix[36] = {
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0
    };

    memset(m, 0, sizeof(*m));
    a = box(m, "ftyp");
    bytes(m, (const uint8_t *)"isom", 4);
    be32(m, 0x200);
    bytes(m, (const uint8_t *)"isomiso6mp41", 12);
    endbox(m, a);

    {
        size_t moov = box(m, "moov");
        a = box(m, "mvhd");
        be32(m, 0);
        zeros(m, 8);
        be32(m, 1000);
        be32(m, 1000);
        be32(m, 0x00010000);
        be16(m, 0x0100);
        zeros(m, 10);
        bytes(m, matrix, sizeof(matrix));
        zeros(m, 24);
        be32(m, 2);
        endbox(m, a);

        {
            size_t trak = box(m, "trak");
            a = box(m, "tkhd");
            be32(m, 7);
            zeros(m, 8);
            be32(m, 1);
            be32(m, 0);
            be32(m, 1000);
            zeros(m, 8);
            be16(m, 0);
            be16(m, 0);
            be16(m, 0);
            be16(m, 0);
            bytes(m, matrix, sizeof(matrix));
            be32(m, 64 << 16);
            be32(m, 64 << 16);
            endbox(m, a);

            {
                size_t mdia = box(m, "mdia");
                a = box(m, "mdhd");
                be32(m, 0);
                zeros(m, 8);
                be32(m, 1000);
                be32(m, 1000);
                be16(m, 0x55c4);
                be16(m, 0);
                endbox(m, a);

                a = box(m, "hdlr");
                be32(m, 0);
                be32(m, 0);
                bytes(m, (const uint8_t *)"vide", 4);
                zeros(m, 12);
                byte(m, 0);
                endbox(m, a);

                {
                    size_t minf = box(m, "minf");
                    a = box(m, "vmhd");
                    be32(m, 1);
                    zeros(m, 8);
                    endbox(m, a);

                    {
                        size_t dinf = box(m, "dinf");
                        size_t dref = box(m, "dref");
                        be32(m, 0);
                        be32(m, 1);
                        a = box(m, "url ");
                        be32(m, 1);
                        endbox(m, a);
                        endbox(m, dref);
                        endbox(m, dinf);
                    }

                    {
                        size_t stbl = box(m, "stbl");
                        size_t stsd = box(m, "stsd");
                        size_t hvc1;
                        be32(m, 0);
                        be32(m, 1);
                        hvc1 = box(m, "hvc1");
                        zeros(m, 6);
                        be16(m, 1);
                        zeros(m, 16);
                        be16(m, 64);
                        be16(m, 64);
                        be32(m, 0x00480000);
                        be32(m, 0x00480000);
                        be32(m, 0);
                        be16(m, 1);
                        zeros(m, 32);
                        be16(m, 24);
                        be16(m, 0xffff);

                        a = box(m, "hvcC");
                        byte(m, 1);
                        byte(m, 1);
                        be32(m, 0x60000000);
                        zeros(m, 6);
                        byte(m, 120);
                        be16(m, 0xf000);
                        byte(m, 0xfc);
                        byte(m, 0xfd);
                        byte(m, 0xf8);
                        byte(m, 0xf8);
                        be16(m, 0);
                        byte(m, 0x0f); /* four-byte NAL lengths */
                        byte(m, 3);
                        config_nal(m, 32, vps);
                        config_nal(m, 33, sps);
                        config_nal(m, 34, pps);
                        endbox(m, a);
                        endbox(m, hvc1);
                        endbox(m, stsd);

                        a = box(m, "stts");
                        be32(m, 0);
                        be32(m, 1);
                        be32(m, 1);
                        be32(m, 1000);
                        endbox(m, a);

                        a = box(m, "stsc");
                        be32(m, 0);
                        be32(m, 1);
                        be32(m, 1);
                        be32(m, 1);
                        be32(m, 1);
                        endbox(m, a);

                        a = box(m, "stsz");
                        be32(m, 0);
                        be32(m, 0);
                        be32(m, 1);
                        sample_size_offset = m->n;
                        be32(m, 0);
                        endbox(m, a);

                        a = box(m, "stco");
                        be32(m, 0);
                        be32(m, 1);
                        stco_offset = m->n;
                        be32(m, 0);
                        endbox(m, a);

                        /* Per-sample CENC auxiliary information. */
                        a = box(m, "senc");
                        be32(m, 0);
                        be32(m, 1);
                        zeros(m, 8);
                        endbox(m, a);

                        endbox(m, stbl);
                    }
                    endbox(m, minf);
                }
                endbox(m, mdia);
            }
            endbox(m, trak);
        }
        endbox(m, moov);
    }

    a = box(m, "mdat");
    sample_start = m->n;
    sample_nal(m, vps);
    sample_nal(m, sps);
    sample_nal(m, pps);
    sample_nal(m, slice);
    sample_end = m->n;
    endbox(m, a);
    patch32(m, stco_offset, (uint32_t)sample_start);
    patch32(m, sample_size_offset, (uint32_t)(sample_end - sample_start));

    return !m->failed && !vps->failed && !sps->failed &&
           !pps->failed && !slice->failed;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char source_name[128], mp4_name[128], crypt_name[128], filter_name[256];
    FILE *fp;
    GF_BitStream *fields;
    GF_FilterSession *fs;
    GF_Err e;
    Bits vps, sps, pps, slice;
    MP4 *mp4;
    unsigned negative, positive, poc;

    if (size < 3 || size > 16384) return 0;

    /*
     * These reads determine the actual RPS syntax placed in the CENC-track
     * sample. Reassigning the same bitstream also exercises its public
     * buffer-reuse API on the fuzz input before either filter session runs.
     */
    fields = gf_bs_new(data, size, GF_BITSTREAM_READ);
    if (!fields) return 0;
    negative = gf_bs_read_u8(fields);
    if (gf_bs_reassign_buffer(fields, data + 1, size - 1) != GF_OK) {
        gf_bs_del(fields);
        return 0;
    }
    positive = gf_bs_read_u8(fields);
    poc = data[2];
    gf_bs_del(fields);

    make_vps(&vps);
    make_sps(&sps);
    make_pps(&pps);
    make_slice(&slice, negative, positive, poc, data, size);

    mp4 = (MP4 *)malloc(sizeof(*mp4));
    if (!mp4) return 0;

    snprintf(source_name, sizeof(source_name), "/tmp/libfuzzer.%d", getpid());
    snprintf(mp4_name, sizeof(mp4_name), "/tmp/libfuzzer.%d.cenc.mp4", getpid());
    snprintf(crypt_name, sizeof(crypt_name), "/tmp/libfuzzer.%d.cenc.xml", getpid());

    if (make_mp4(mp4, &vps, &sps, &pps, &slice)) {
        fp = fopen(mp4_name, "wb");
        if (fp) {
            fwrite(mp4->b, 1, mp4->n, fp);
            fclose(fp);

            fp = fopen(crypt_name, "wb");
            if (fp) {
                static const char configuration[] =
                    "<GPACDRM type=\"CENC AES-CTR\">"
                    "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
                    "first_IV=\"0x0000000000000000\" "
                    "KID=\"0x00112233445566778899AABBCCDDEEFF\" "
                    "key=\"0x00112233445566778899AABBCCDDEEFF\"/>"
                    "</GPACDRM>";
                fwrite(configuration, 1, sizeof(configuration) - 1, fp);
                fclose(fp);

                snprintf(filter_name, sizeof(filter_name),
                         "cecrypt:cfile=%s", crypt_name);
                fs = gf_fs_new_defaults(0);
                if (fs) {
                    gf_fs_load_source(fs, mp4_name, NULL, NULL, &e);
                    gf_fs_load_filter(fs, filter_name, &e);
                    gf_fs_load_filter(fs, "inspect", &e);
                    gf_fs_run(fs);
                    gf_fs_del(fs);
                }
                unlink(crypt_name);
            }
            unlink(mp4_name);
        }
    }
    free(mp4);

    /* Preserve the reference target's exact bytes-to-source mapping. */
    fp = fopen(source_name, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, source_name, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(source_name);
    return 0;
}