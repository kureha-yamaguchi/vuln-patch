#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *data;
    size_t size;
    size_t capacity;
    int failed;
} Buffer;

typedef struct {
    uint8_t data[4096];
    size_t bits;
    int failed;
} BitWriter;

typedef struct {
    uint8_t data[8192];
    size_t size;
} Nal;

static void put_bytes(Buffer *b, const void *src, size_t n)
{
    if (b->failed) return;
    if (n > b->capacity - b->size) {
        b->failed = 1;
        return;
    }
    memcpy(b->data + b->size, src, n);
    b->size += n;
}

static void put_byte(Buffer *b, uint8_t v)
{
    put_bytes(b, &v, 1);
}

static void put_zeros(Buffer *b, size_t n)
{
    static const uint8_t zero[32];
    while (n) {
        size_t count = n < sizeof(zero) ? n : sizeof(zero);
        put_bytes(b, zero, count);
        n -= count;
    }
}

static void put_u16(Buffer *b, uint16_t v)
{
    put_byte(b, (uint8_t)(v >> 8));
    put_byte(b, (uint8_t)v);
}

static void put_u32(Buffer *b, uint32_t v)
{
    put_byte(b, (uint8_t)(v >> 24));
    put_byte(b, (uint8_t)(v >> 16));
    put_byte(b, (uint8_t)(v >> 8));
    put_byte(b, (uint8_t)v);
}

static void patch_u32(Buffer *b, size_t at, uint32_t v)
{
    if (at > b->size || b->size - at < 4) {
        b->failed = 1;
        return;
    }
    b->data[at] = (uint8_t)(v >> 24);
    b->data[at + 1] = (uint8_t)(v >> 16);
    b->data[at + 2] = (uint8_t)(v >> 8);
    b->data[at + 3] = (uint8_t)v;
}

static size_t begin_box(Buffer *b, const char type[4])
{
    size_t at = b->size;
    put_u32(b, 0);
    put_bytes(b, type, 4);
    return at;
}

static void end_box(Buffer *b, size_t at)
{
    if (b->size - at > UINT32_MAX) {
        b->failed = 1;
        return;
    }
    patch_u32(b, at, (uint32_t)(b->size - at));
}

static void bit(BitWriter *w, unsigned value)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->data)) {
        w->failed = 1;
        return;
    }
    if (!(w->bits & 7)) w->data[byte] = 0;
    if (value) w->data[byte] |= (uint8_t)(0x80u >> (w->bits & 7));
    w->bits++;
}

static void bits(BitWriter *w, uint64_t value, unsigned count)
{
    while (count) {
        count--;
        bit(w, (unsigned)((value >> count) & 1));
    }
}

static void ue(BitWriter *w, unsigned value)
{
    unsigned n = value + 1;
    unsigned width = 0;
    unsigned t = n;
    while (t >>= 1) width++;
    while (width--) bit(w, 0);
    t = n;
    width = 0;
    while (t >>= 1) width++;
    bits(w, n, width + 1);
}

static void trailing_bits(BitWriter *w)
{
    bit(w, 1);
    while (w->bits & 7) bit(w, 0);
}

static void profile_tier_level(BitWriter *w)
{
    bits(w, 1, 8);             /* Main profile */
    bits(w, 0x60000000u, 32); /* Profile compatibility */
    bits(w, 0, 4);
    bits(w, 0, 44);
    bits(w, 120, 8);
}

static int finish_nal(Nal *nal, uint8_t header, const BitWriter *w)
{
    size_t i, n = (w->bits + 7) / 8;
    unsigned zeros = 0;

    if (w->failed || n > sizeof(w->data)) return 0;
    nal->size = 0;
    nal->data[nal->size++] = header;
    nal->data[nal->size++] = 1;

    for (i = 0; i < n; i++) {
        uint8_t v = w->data[i];
        if (zeros >= 2 && v <= 3) {
            if (nal->size >= sizeof(nal->data)) return 0;
            nal->data[nal->size++] = 3;
            zeros = 0;
        }
        if (nal->size >= sizeof(nal->data)) return 0;
        nal->data[nal->size++] = v;
        zeros = v ? 0 : zeros + 1;
    }
    return 1;
}

static int make_vps(Nal *nal)
{
    BitWriter w = {{0}, 0, 0};
    bits(&w, 0, 4);
    bit(&w, 1);
    bit(&w, 1);
    bits(&w, 0, 6);
    bits(&w, 0, 3);
    bit(&w, 1);
    bits(&w, 0xffff, 16);
    profile_tier_level(&w);
    bit(&w, 0);
    ue(&w, 4);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 6);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    trailing_bits(&w);
    return finish_nal(nal, 0x40, &w);
}

static int make_sps(Nal *nal)
{
    BitWriter w = {{0}, 0, 0};
    bits(&w, 0, 4);
    bits(&w, 0, 3);
    bit(&w, 1);
    profile_tier_level(&w);
    ue(&w, 0);
    ue(&w, 1);
    ue(&w, 64);
    ue(&w, 64);
    bit(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 4);
    bit(&w, 0);
    ue(&w, 4);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    ue(&w, 0); /* RPS is carried in the slice header. */
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    trailing_bits(&w);
    return finish_nal(nal, 0x42, &w);
}

static int make_pps(Nal *nal)
{
    BitWriter w = {{0}, 0, 0};
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bits(&w, 0, 3);
    bit(&w, 0);
    bit(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    ue(&w, 0);
    bit(&w, 0);
    bit(&w, 0);
    trailing_bits(&w);
    return finish_nal(nal, 0x44, &w);
}

static int make_slice(Nal *nal, const uint8_t *data, size_t size)
{
    BitWriter w = {{0}, 0, 0};
    unsigned negative, positive, i;
    size_t n;

    if (size < 2) return 0;
    negative = data[0];
    positive = data[1];

    bit(&w, 1); /* first_slice_segment_in_pic_flag */
    ue(&w, 0); /* PPS */
    ue(&w, 1); /* P slice */
    bits(&w, size > 2 ? data[2] : 1, 8); /* POC LSB */
    bit(&w, 0); /* Explicit short-term RPS */

    /* Neither count is clamped to the parser's fixed-size RPS arrays. */
    ue(&w, negative);
    ue(&w, positive);
    for (i = 0; i < negative + positive; i++) {
        ue(&w, 0);
        bit(&w, i == 0 || (size > 3 && (data[3 + i % (size - 3)] & 1)));
    }
    bit(&w, 0); /* num_ref_idx_active_override_flag */
    ue(&w, 0);  /* five_minus_max_num_merge_cand */
    ue(&w, 0);  /* slice_qp_delta */
    trailing_bits(&w);

    if (!finish_nal(nal, 0x02, &w)) return 0;
    n = size - 2;
    if (n > sizeof(nal->data) - nal->size) return 0;
    memcpy(nal->data + nal->size, data + 2, n);
    nal->size += n;
    return 1;
}

static void matrix(Buffer *b)
{
    put_u32(b, 0x00010000);
    put_u32(b, 0);
    put_u32(b, 0);
    put_u32(b, 0);
    put_u32(b, 0x00010000);
    put_u32(b, 0);
    put_u32(b, 0);
    put_u32(b, 0);
    put_u32(b, 0x40000000);
}

static void configuration_array(Buffer *b, unsigned type, const Nal *nal)
{
    put_byte(b, (uint8_t)(0x80 | type));
    put_u16(b, 1);
    put_u16(b, (uint16_t)nal->size);
    put_bytes(b, nal->data, nal->size);
}

static void sample_nal(Buffer *b, const Nal *nal)
{
    put_u32(b, (uint32_t)nal->size);
    put_bytes(b, nal->data, nal->size);
}

static int make_mp4(Buffer *b, const Nal *vps, const Nal *sps,
                    const Nal *pps, const Nal *slice)
{
    size_t box, moov, trak, mdia, minf, dinf, dref;
    size_t stbl, stsd, entry, hvcc, stco, offset_at, mdat;
    uint32_t sample_size = (uint32_t)(
        16 + vps->size + sps->size + pps->size + slice->size);

    box = begin_box(b, "ftyp");
    put_bytes(b, "isom", 4);
    put_u32(b, 0x200);
    put_bytes(b, "isomiso6mp41hvc1", 16);
    end_box(b, box);

    moov = begin_box(b, "moov");
    box = begin_box(b, "mvhd");
    put_u32(b, 0);
    put_zeros(b, 8);
    put_u32(b, 1000);
    put_u32(b, 1000);
    put_u32(b, 0x00010000);
    put_u16(b, 0x0100);
    put_zeros(b, 10);
    matrix(b);
    put_zeros(b, 24);
    put_u32(b, 2);
    end_box(b, box);

    trak = begin_box(b, "trak");
    box = begin_box(b, "tkhd");
    put_u32(b, 7);
    put_zeros(b, 8);
    put_u32(b, 1);
    put_u32(b, 0);
    put_u32(b, 1000);
    put_zeros(b, 8);
    put_zeros(b, 8);
    matrix(b);
    put_u32(b, 64 << 16);
    put_u32(b, 64 << 16);
    end_box(b, box);

    mdia = begin_box(b, "mdia");
    box = begin_box(b, "mdhd");
    put_u32(b, 0);
    put_zeros(b, 8);
    put_u32(b, 1000);
    put_u32(b, 1000);
    put_u16(b, 0x55c4);
    put_u16(b, 0);
    end_box(b, box);

    box = begin_box(b, "hdlr");
    put_u32(b, 0);
    put_u32(b, 0);
    put_bytes(b, "vide", 4);
    put_zeros(b, 12);
    put_bytes(b, "Video", 6);
    end_box(b, box);

    minf = begin_box(b, "minf");
    box = begin_box(b, "vmhd");
    put_u32(b, 1);
    put_zeros(b, 8);
    end_box(b, box);

    dinf = begin_box(b, "dinf");
    dref = begin_box(b, "dref");
    put_u32(b, 0);
    put_u32(b, 1);
    box = begin_box(b, "url ");
    put_u32(b, 1);
    end_box(b, box);
    end_box(b, dref);
    end_box(b, dinf);

    stbl = begin_box(b, "stbl");
    stsd = begin_box(b, "stsd");
    put_u32(b, 0);
    put_u32(b, 1);
    entry = begin_box(b, "hvc1");
    put_zeros(b, 6);
    put_u16(b, 1);
    put_zeros(b, 16);
    put_u16(b, 64);
    put_u16(b, 64);
    put_u32(b, 0x00480000);
    put_u32(b, 0x00480000);
    put_u32(b, 0);
    put_u16(b, 1);
    put_zeros(b, 32);
    put_u16(b, 24);
    put_u16(b, 0xffff);

    hvcc = begin_box(b, "hvcC");
    put_byte(b, 1);
    put_byte(b, 1);
    put_u32(b, 0x60000000);
    put_zeros(b, 6);
    put_byte(b, 120);
    put_u16(b, 0xf000);
    put_byte(b, 0xfc);
    put_byte(b, 0xfd);
    put_byte(b, 0xf8);
    put_byte(b, 0xf8);
    put_u16(b, 0);
    put_byte(b, 0x0f); /* Four-byte NAL lengths. */
    put_byte(b, 3);
    configuration_array(b, 32, vps);
    configuration_array(b, 33, sps);
    configuration_array(b, 34, pps);
    end_box(b, hvcc);
    end_box(b, entry);
    end_box(b, stsd);

    box = begin_box(b, "stts");
    put_u32(b, 0);
    put_u32(b, 1);
    put_u32(b, 1);
    put_u32(b, 1000);
    end_box(b, box);

    box = begin_box(b, "stsc");
    put_u32(b, 0);
    put_u32(b, 1);
    put_u32(b, 1);
    put_u32(b, 1);
    put_u32(b, 1);
    end_box(b, box);

    box = begin_box(b, "stsz");
    put_u32(b, 0);
    put_u32(b, 0);
    put_u32(b, 1);
    put_u32(b, sample_size);
    end_box(b, box);

    stco = begin_box(b, "stco");
    put_u32(b, 0);
    put_u32(b, 1);
    offset_at = b->size;
    put_u32(b, 0);
    end_box(b, stco);
    end_box(b, stbl);
    end_box(b, minf);
    end_box(b, mdia);
    end_box(b, trak);
    end_box(b, moov);

    mdat = begin_box(b, "mdat");
    patch_u32(b, offset_at, (uint32_t)b->size);
    sample_nal(b, vps);
    sample_nal(b, sps);
    sample_nal(b, pps);
    sample_nal(b, slice);
    end_box(b, mdat);
    return !b->failed;
}

static int write_file(const char *path, const void *data, size_t size)
{
    FILE *fp = fopen(path, "wb");
    int ok;
    if (!fp) return 0;
    ok = !size || fwrite(data, 1, size, fp) == size;
    if (fclose(fp)) ok = 0;
    return ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char original[256], mp4_path[256], drm_path[256], filter[512];
    static const char drm_config[] =
        "<GPACDRM type=\"CENC AES-CTR\">"
        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"8\" "
        "first_IV=\"0x0102030405060708\" "
        "KID=\"0x00112233445566778899AABBCCDDEEFF\" "
        "key=\"0x000102030405060708090A0B0C0D0E0F\"/>"
        "</GPACDRM>";
    Nal *vps, *sps, *pps, *slice;
    Buffer mp4;
    GF_FilterSession *fs;
    GF_Err e;

    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }
    if (size < 2 || size > 8192) return 0;

    snprintf(original, sizeof(original), "/tmp/libfuzzer.%d", getpid());
    snprintf(mp4_path, sizeof(mp4_path), "/tmp/libfuzzer-cenc.%d.mp4", getpid());
    snprintf(drm_path, sizeof(drm_path), "/tmp/libfuzzer-cenc.%d.xml", getpid());

    vps = malloc(sizeof(*vps));
    sps = malloc(sizeof(*sps));
    pps = malloc(sizeof(*pps));
    slice = malloc(sizeof(*slice));
    mp4.data = malloc(65536);
    mp4.size = 0;
    mp4.capacity = 65536;
    mp4.failed = 0;

    if (vps && sps && pps && slice && mp4.data &&
        make_vps(vps) && make_sps(sps) && make_pps(pps) &&
        make_slice(slice, data, size) &&
        make_mp4(&mp4, vps, sps, pps, slice) &&
        write_file(mp4_path, mp4.data, mp4.size) &&
        write_file(drm_path, drm_config, sizeof(drm_config) - 1)) {
        /* Encrypt the HEVC sample first. CENC determines its clear slice-header
           bytes through its own HEVC parsing path, not through inspect. */
        fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, mp4_path, NULL, NULL, &e);
            snprintf(filter, sizeof(filter), "cecrypt:cfile=%s", drm_path);
            gf_fs_load_filter(fs, filter, &e);
            gf_fs_load_filter(fs, "inspect:deep", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    free(mp4.data);
    free(slice);
    free(pps);
    free(sps);
    free(vps);
    unlink(drm_path);
    unlink(mp4_path);

    /* Preserve the reference harness's exact bytes-to-source mapping so its
       recorded input remains an anchor after the CENC route has run. */
    if (write_file(original, data, size)) {
        fs = gf_fs_new_defaults(0);
        if (fs) {
            gf_fs_load_source(fs, original, NULL, NULL, &e);
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }
    unlink(original);
    return 0;
}