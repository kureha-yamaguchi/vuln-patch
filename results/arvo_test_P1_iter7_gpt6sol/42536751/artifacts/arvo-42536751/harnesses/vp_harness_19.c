#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define NAL_CAP 16384
#define MP4_CAP 65536

typedef struct {
    uint8_t bytes[NAL_CAP];
    size_t bit;
    int ok;
} BitWriter;

typedef struct {
    uint8_t *bytes;
    size_t len;
    size_t cap;
    int ok;
} MP4Writer;

static void bits(BitWriter *w, uint32_t value, unsigned count)
{
    unsigned i;
    if (!w->ok || count > 32 || w->bit + count > NAL_CAP * 8) {
        w->ok = 0;
        return;
    }
    for (i = count; i; --i) {
        size_t p = w->bit++;
        if ((value >> (i - 1)) & 1)
            w->bytes[p / 8] |= (uint8_t)(0x80u >> (p % 8));
    }
}

static void ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1) width++;
    bits(w, 0, width - 1);
    bits(w, code, width);
}

static void trailing_bits(BitWriter *w)
{
    bits(w, 1, 1);
    while (w->bit & 7) bits(w, 0, 1);
}

static void profile_tier_level(BitWriter *w)
{
    bits(w, 1, 8);
    bits(w, 0x60000000u, 32);
    bits(w, 0x90000000u, 32);
    bits(w, 0, 16);
    bits(w, 93, 8);
}

static size_t make_vps(uint8_t *out)
{
    BitWriter w = {{0}, 0, 1};
    bits(&w, 0x40, 8);
    bits(&w, 0x01, 8);
    bits(&w, 0, 4);
    bits(&w, 1, 1);
    bits(&w, 1, 1);
    bits(&w, 0, 6);
    bits(&w, 0, 3);
    bits(&w, 1, 1);
    bits(&w, 0xffff, 16);
    profile_tier_level(&w);
    bits(&w, 0, 1);
    ue(&w, 4);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 6);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    trailing_bits(&w);
    if (!w.ok) return 0;
    memcpy(out, w.bytes, w.bit / 8);
    return w.bit / 8;
}

static size_t make_sps(uint8_t *out)
{
    BitWriter w = {{0}, 0, 1};
    bits(&w, 0x42, 8);
    bits(&w, 0x01, 8);
    bits(&w, 0, 4);
    bits(&w, 0, 3);
    bits(&w, 1, 1);
    profile_tier_level(&w);
    ue(&w, 0);
    ue(&w, 1);
    ue(&w, 64);
    ue(&w, 64);
    bits(&w, 0, 1);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 4);
    bits(&w, 0, 1);
    ue(&w, 4);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    trailing_bits(&w);
    if (!w.ok) return 0;
    memcpy(out, w.bytes, w.bit / 8);
    return w.bit / 8;
}

static size_t make_pps(uint8_t *out)
{
    BitWriter w = {{0}, 0, 1};
    bits(&w, 0x44, 8);
    bits(&w, 0x01, 8);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 3);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    ue(&w, 0);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    ue(&w, 0);
    bits(&w, 0, 1);
    bits(&w, 0, 1);
    trailing_bits(&w);
    if (!w.ok) return 0;
    memcpy(out, w.bytes, w.bit / 8);
    return w.bit / 8;
}

/* The two RPS counts are full-range fuzz bytes, not bounded to HEVC's
   fixed-size reference-picture arrays. */
static size_t make_slice(uint8_t *out, const uint8_t *data, size_t size,
                         uint8_t negative, uint8_t positive)
{
    BitWriter w = {{0}, 0, 1};
    unsigned i, total = (unsigned)negative + (unsigned)positive;
    size_t body;

    bits(&w, 0x02, 8); /* TRAIL_R */
    bits(&w, 0x01, 8);
    bits(&w, 1, 1);    /* first_slice_segment_in_pic_flag */
    ue(&w, 0);        /* PPS 0 */
    ue(&w, (data[2] & 1) ? 0 : 1); /* B or P */
    bits(&w, data[3], 8);
    ue(&w, negative);
    ue(&w, positive);

    for (i = 0; i < total; ++i) {
        uint8_t delta = data[4 + ((size_t)i * 2) % (size - 4)];
        uint8_t used = data[4 + ((size_t)i * 2 + 1) % (size - 4)];
        ue(&w, delta);
        bits(&w, used & 1, 1);
    }

    bits(&w, 0, 1); /* num_ref_idx_active_override_flag */
    if (data[2] & 1) bits(&w, 0, 1); /* mvd_l1_zero_flag */
    ue(&w, 0);     /* five_minus_max_num_merge_cand */
    ue(&w, 0);     /* slice_qp_delta */
    trailing_bits(&w);
    if (!w.ok) return 0;

    body = size - 4;
    if (body > 8192) body = 8192;
    if (w.bit / 8 + body > NAL_CAP) return 0;
    memcpy(w.bytes + w.bit / 8, data + 4, body);
    memcpy(out, w.bytes, w.bit / 8 + body);
    return w.bit / 8 + body;
}

static void raw(MP4Writer *w, const void *p, size_t n)
{
    if (!w->ok || n > w->cap - w->len) {
        w->ok = 0;
        return;
    }
    memcpy(w->bytes + w->len, p, n);
    w->len += n;
}

static void u8w(MP4Writer *w, uint8_t v) { raw(w, &v, 1); }

static void u16w(MP4Writer *w, uint16_t v)
{
    u8w(w, (uint8_t)(v >> 8));
    u8w(w, (uint8_t)v);
}

static void u32w(MP4Writer *w, uint32_t v)
{
    u8w(w, (uint8_t)(v >> 24));
    u8w(w, (uint8_t)(v >> 16));
    u8w(w, (uint8_t)(v >> 8));
    u8w(w, (uint8_t)v);
}

static void patch32(MP4Writer *w, size_t p, uint32_t v)
{
    if (!w->ok || p + 4 > w->len) {
        w->ok = 0;
        return;
    }
    w->bytes[p] = (uint8_t)(v >> 24);
    w->bytes[p + 1] = (uint8_t)(v >> 16);
    w->bytes[p + 2] = (uint8_t)(v >> 8);
    w->bytes[p + 3] = (uint8_t)v;
}

static size_t box(MP4Writer *w, const char *type)
{
    size_t start = w->len;
    u32w(w, 0);
    raw(w, type, 4);
    return start;
}

static void end_box(MP4Writer *w, size_t start)
{
    if (w->len - start > UINT32_MAX) w->ok = 0;
    if (w->ok) patch32(w, start, (uint32_t)(w->len - start));
}

static void identity_matrix(MP4Writer *w)
{
    static const uint32_t m[9] = {
        0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000
    };
    unsigned i;
    for (i = 0; i < 9; ++i) u32w(w, m[i]);
}

static void nal_array(MP4Writer *w, uint8_t type,
                      const uint8_t *nal, size_t len)
{
    u8w(w, (uint8_t)(0x80 | type));
    u16w(w, 1);
    u16w(w, (uint16_t)len);
    raw(w, nal, len);
}

static void length_prefixed_nal(MP4Writer *w,
                                const uint8_t *nal, size_t len)
{
    u32w(w, (uint32_t)len);
    raw(w, nal, len);
}

static int make_mp4(MP4Writer *w,
                    const uint8_t *vps, size_t nv,
                    const uint8_t *sps, size_t ns,
                    const uint8_t *pps, size_t np,
                    const uint8_t *slice, size_t nl)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, hvc1, hvcc;
    size_t stts, stsc, stsz, stco, stss, mdat, chunk_offset;
    unsigned i;
    uint32_t sample_size = (uint32_t)(16 + nv + ns + np + nl);

    ftyp = box(w, "ftyp");
    raw(w, "isom", 4); u32w(w, 0x200);
    raw(w, "isomiso6mp41hvc1", 16);
    end_box(w, ftyp);

    moov = box(w, "moov");
    mvhd = box(w, "mvhd");
    u32w(w, 0); u32w(w, 0); u32w(w, 0);
    u32w(w, 1000); u32w(w, 1000);
    u32w(w, 0x10000); u16w(w, 0x100); u16w(w, 0);
    u32w(w, 0); u32w(w, 0);
    identity_matrix(w);
    for (i = 0; i < 6; ++i) u32w(w, 0);
    u32w(w, 2);
    end_box(w, mvhd);

    trak = box(w, "trak");
    tkhd = box(w, "tkhd");
    u32w(w, 7); u32w(w, 0); u32w(w, 0);
    u32w(w, 1); u32w(w, 0); u32w(w, 1000);
    u32w(w, 0); u32w(w, 0);
    u16w(w, 0); u16w(w, 0); u16w(w, 0); u16w(w, 0);
    identity_matrix(w);
    u32w(w, 64u << 16); u32w(w, 64u << 16);
    end_box(w, tkhd);

    mdia = box(w, "mdia");
    mdhd = box(w, "mdhd");
    u32w(w, 0); u32w(w, 0); u32w(w, 0);
    u32w(w, 1000); u32w(w, 1000);
    u16w(w, 0x55c4); u16w(w, 0);
    end_box(w, mdhd);

    hdlr = box(w, "hdlr");
    u32w(w, 0); u32w(w, 0);
    raw(w, "vide", 4);
    u32w(w, 0); u32w(w, 0); u32w(w, 0);
    raw(w, "VideoHandler", 13);
    end_box(w, hdlr);

    minf = box(w, "minf");
    vmhd = box(w, "vmhd");
    u32w(w, 1); u16w(w, 0);
    u16w(w, 0); u16w(w, 0); u16w(w, 0);
    end_box(w, vmhd);

    dinf = box(w, "dinf");
    dref = box(w, "dref");
    u32w(w, 0); u32w(w, 1);
    url = box(w, "url ");
    u32w(w, 1);
    end_box(w, url);
    end_box(w, dref);
    end_box(w, dinf);

    stbl = box(w, "stbl");
    stsd = box(w, "stsd");
    u32w(w, 0); u32w(w, 1);
    hvc1 = box(w, "hvc1");
    for (i = 0; i < 6; ++i) u8w(w, 0);
    u16w(w, 1);
    for (i = 0; i < 4; ++i) u32w(w, 0);
    u16w(w, 64); u16w(w, 64);
    u32w(w, 0x480000); u32w(w, 0x480000);
    u32w(w, 0); u16w(w, 1);
    for (i = 0; i < 32; ++i) u8w(w, 0);
    u16w(w, 24); u16w(w, 0xffff);

    hvcc = box(w, "hvcC");
    u8w(w, 1); u8w(w, 1);
    u32w(w, 0x60000000);
    u32w(w, 0x90000000); u16w(w, 0);
    u8w(w, 93);
    u16w(w, 0xf000);
    u8w(w, 0xfc); u8w(w, 0xfd);
    u8w(w, 0xf8); u8w(w, 0xf8);
    u16w(w, 0); u8w(w, 0x0f); u8w(w, 3);
    nal_array(w, 32, vps, nv);
    nal_array(w, 33, sps, ns);
    nal_array(w, 34, pps, np);
    end_box(w, hvcc);
    end_box(w, hvc1);
    end_box(w, stsd);

    stts = box(w, "stts");
    u32w(w, 0); u32w(w, 1); u32w(w, 1); u32w(w, 1000);
    end_box(w, stts);
    stsc = box(w, "stsc");
    u32w(w, 0); u32w(w, 1);
    u32w(w, 1); u32w(w, 1); u32w(w, 1);
    end_box(w, stsc);
    stsz = box(w, "stsz");
    u32w(w, 0); u32w(w, 0); u32w(w, 1); u32w(w, sample_size);
    end_box(w, stsz);
    stco = box(w, "stco");
    u32w(w, 0); u32w(w, 1);
    chunk_offset = w->len;
    u32w(w, 0);
    end_box(w, stco);
    stss = box(w, "stss");
    u32w(w, 0); u32w(w, 1); u32w(w, 1);
    end_box(w, stss);

    end_box(w, stbl);
    end_box(w, minf);
    end_box(w, mdia);
    end_box(w, trak);
    end_box(w, moov);

    mdat = box(w, "mdat");
    patch32(w, chunk_offset, (uint32_t)w->len);
    length_prefixed_nal(w, vps, nv);
    length_prefixed_nal(w, sps, ns);
    length_prefixed_nal(w, pps, np);
    length_prefixed_nal(w, slice, nl);
    end_box(w, mdat);
    return w->ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char original_path[256], mp4_path[256], drm_path[256], filter_name[512];
    uint8_t vps[NAL_CAP], sps[NAL_CAP], pps[NAL_CAP], slice[NAL_CAP];
    size_t nv, ns, np, nl;
    uint8_t negative, positive;
    GF_BitStream *field_bs;
    MP4Writer mp4;
    GF_FilterSession *fs;
    GF_Err e;
    FILE *fp;

    if (size < 8 || size > 16384) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Read the controlling fields with the library's bitstream API. The
       reassign call reads the second field from the same input, not from a
       separately encoded copy. */
    field_bs = gf_bs_new(data, size, GF_BITSTREAM_READ);
    if (!field_bs) return 0;
    negative = (uint8_t)gf_bs_read_u8(field_bs);
    if (gf_bs_reassign_buffer(field_bs, data + 1, size - 1) != GF_OK) {
        gf_bs_del(field_bs);
        return 0;
    }
    positive = (uint8_t)gf_bs_read_u8(field_bs);
    gf_bs_del(field_bs);

    nv = make_vps(vps);
    ns = make_sps(sps);
    np = make_pps(pps);
    nl = make_slice(slice, data, size, negative, positive);
    if (!nv || !ns || !np || !nl) return 0;

    mp4.bytes = (uint8_t *)malloc(MP4_CAP);
    if (!mp4.bytes) return 0;
    mp4.len = 0;
    mp4.cap = MP4_CAP;
    mp4.ok = 1;
    if (!make_mp4(&mp4, vps, nv, sps, ns, pps, np, slice, nl)) {
        free(mp4.bytes);
        return 0;
    }

    snprintf(original_path, sizeof(original_path),
             "/tmp/libfuzzer.%d", (int)getpid());
    snprintf(mp4_path, sizeof(mp4_path),
             "/tmp/libfuzzer.%d.cenc.mp4", (int)getpid());
    snprintf(drm_path, sizeof(drm_path),
             "/tmp/libfuzzer.%d.cenc.xml", (int)getpid());

    /* Preserve the reference harness's exact raw-file mapping for the
       recorded seed. The CENC track is a separate, in-harness-built route. */
    fp = fopen(original_path, "wb");
    if (!fp) {
        free(mp4.bytes);
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fp = fopen(mp4_path, "wb");
    if (fp) {
        int ready = fwrite(mp4.bytes, mp4.len, 1, fp) == 1;
        fclose(fp);
        if (ready) {
            fp = fopen(drm_path, "wb");
            if (fp) {
                static const char config[] =
                    "<?xml version=\"1.0\"?>\n"
                    "<GPACDRM type=\"CENC AES-CTR\">\n"
                    " <CrypTrack trackID=\"1\" IsEncrypted=\"1\""
                    " IV_size=\"8\" first_IV=\"0x0000000000000000\""
                    " scheme_type=\"cenc\">\n"
                    "  <key KID=\"0x00112233445566778899aabbccddeeff\""
                    " value=\"0x00112233445566778899aabbccddeeff\"/>\n"
                    " </CrypTrack>\n"
                    "</GPACDRM>\n";
                ready = fwrite(config, sizeof(config) - 1, 1, fp) == 1;
                fclose(fp);

                if (ready) {
                    /* Encrypting clear HEVC samples exercises CENC's
                       NAL-header clear-byte calculation before inspection. */
                    snprintf(filter_name, sizeof(filter_name),
                             "cecrypt:cfile=%s", drm_path);
                    fs = gf_fs_new_defaults(0);
                    if (fs) {
                        gf_fs_load_source(fs, mp4_path, NULL, NULL, &e);
                        gf_fs_load_filter(fs, filter_name, &e);
                        gf_fs_load_filter(fs, "inspect", &e);
                        gf_fs_run(fs);
                        gf_fs_del(fs);
                    }
                }
            }
        }
    }
    free(mp4.bytes);
    unlink(mp4_path);
    unlink(drm_path);

    /* Retain the seed's original bytes-to-API mapping as the anchor. */
    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, original_path, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(original_path);
    return 0;
}