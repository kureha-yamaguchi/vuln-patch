#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Construct a small HEVC-in-ISO-BMFF source for the CENC filter. The original
 * fuzz bytes are also passed unchanged to the reference harness's source path.
 */
typedef struct {
    uint8_t bytes[8192];
    size_t bits;
    int failed;
} BitWriter;

typedef struct {
    uint8_t bytes[32768];
    size_t size;
    int failed;
} FileWriter;

static void bit(BitWriter *w, unsigned value)
{
    size_t byte = w->bits / 8;
    if (byte >= sizeof(w->bytes)) {
        w->failed = 1;
        return;
    }
    if (value) w->bytes[byte] |= (uint8_t)(0x80u >> (w->bits & 7));
    w->bits++;
}

static void bits(BitWriter *w, uint32_t value, unsigned count)
{
    while (count) {
        --count;
        bit(w, (value >> count) & 1);
    }
}

static void ue(BitWriter *w, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (uint32_t n = code; n; n >>= 1) width++;
    for (i = 1; i < width; i++) bit(w, 0);
    bits(w, code, width);
}

static void trailing(BitWriter *w)
{
    bit(w, 1);
    while (w->bits & 7) bit(w, 0);
}

static void profile_tier_level(BitWriter *w)
{
    bits(w, 1, 8);           /* Main profile */
    bits(w, 0x60000000u, 32);
    bits(w, 0, 16);
    bits(w, 0, 16);
    bits(w, 0, 12);
    bits(w, 120, 8);
}

static size_t nal_from_rbsp(uint8_t *out, size_t capacity, uint8_t header,
                            const BitWriter *rbsp)
{
    size_t n = 0, zeroes = 0, length = (rbsp->bits + 7) / 8;
    if (rbsp->failed || capacity < 2) return 0;
    out[n++] = header;
    out[n++] = 1;            /* nuh_layer_id=0, temporal_id_plus1=1 */
    for (size_t i = 0; i < length; i++) {
        uint8_t c = rbsp->bytes[i];
        if (zeroes >= 2 && c <= 3) {
            if (n == capacity) return 0;
            out[n++] = 3;
            zeroes = 0;
        }
        if (n == capacity) return 0;
        out[n++] = c;
        zeroes = c ? 0 : zeroes + 1;
    }
    return n;
}

static size_t make_vps(uint8_t *out, size_t capacity)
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
    trailing(&w);
    return nal_from_rbsp(out, capacity, 0x40, &w);
}

static size_t make_sps(uint8_t *out, size_t capacity)
{
    BitWriter w = {{0}, 0, 0};
    bits(&w, 0, 4);
    bits(&w, 0, 3);
    bit(&w, 1);
    profile_tier_level(&w);
    ue(&w, 0);               /* sps_seq_parameter_set_id */
    ue(&w, 1);               /* 4:2:0 */
    ue(&w, 64);
    ue(&w, 64);
    bit(&w, 0);              /* conformance_window_flag */
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 4);               /* eight-bit POC LSB */
    bit(&w, 0);              /* sub-layer ordering info */
    ue(&w, 4);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 3);
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);              /* scaling lists */
    bit(&w, 0);              /* AMP */
    bit(&w, 0);              /* SAO */
    bit(&w, 0);              /* PCM */
    ue(&w, 0);               /* RPS supplied by the slice, not the SPS */
    bit(&w, 0);              /* long-term references */
    bit(&w, 0);              /* temporal MVP */
    bit(&w, 0);              /* strong intra smoothing */
    bit(&w, 0);              /* VUI */
    bit(&w, 0);              /* SPS extensions */
    trailing(&w);
    return nal_from_rbsp(out, capacity, 0x42, &w);
}

static size_t make_pps(uint8_t *out, size_t capacity)
{
    BitWriter w = {{0}, 0, 0};
    ue(&w, 0);
    ue(&w, 0);
    bit(&w, 0);              /* dependent slice segments */
    bit(&w, 0);              /* output flag */
    bits(&w, 0, 3);
    bit(&w, 0);              /* sign-data hiding */
    bit(&w, 0);              /* CABAC init */
    ue(&w, 0);               /* one default L0 reference */
    ue(&w, 0);
    ue(&w, 0);               /* signed init_qp_minus26 = 0 */
    bit(&w, 0);              /* constrained intra prediction */
    bit(&w, 0);              /* transform skip */
    bit(&w, 0);              /* CU QP delta */
    ue(&w, 0);               /* signed chroma QP offsets = 0 */
    ue(&w, 0);
    bit(&w, 0);              /* slice chroma QP offsets */
    bit(&w, 0);              /* weighted prediction */
    bit(&w, 0);              /* weighted biprediction */
    bit(&w, 0);              /* transquant bypass */
    bit(&w, 0);              /* tiles */
    bit(&w, 0);              /* entropy-coding synchronization */
    bit(&w, 0);              /* loop filter across slices */
    bit(&w, 0);              /* deblocking-filter control */
    bit(&w, 0);              /* PPS scaling lists */
    bit(&w, 0);              /* reference-list modification */
    ue(&w, 0);               /* parallel merge level */
    bit(&w, 0);              /* slice-header extension */
    bit(&w, 0);              /* PPS extension */
    trailing(&w);
    return nal_from_rbsp(out, capacity, 0x44, &w);
}

static size_t make_slice(uint8_t *out, size_t capacity,
                         const uint8_t *data, size_t size)
{
    BitWriter w = {{0}, 0, 0};
    unsigned negative = data[0], positive = data[1];
    unsigned total = negative + positive;

    bit(&w, 1);              /* first_slice_segment_in_pic_flag */
    ue(&w, 0);               /* PPS ID */
    ue(&w, 1);               /* P slice */
    bits(&w, size > 2 ? data[2] : 0, 8);

    /* Explicit short-term RPS. Both counts retain their entire fuzzed
     * eight-bit range, including values beyond fixed-size RPS arrays. */
    ue(&w, negative);
    ue(&w, positive);
    for (unsigned i = 0; i < total; i++) {
        ue(&w, 0);           /* delta_poc_minus1 */
        bit(&w, i == 0 || (size && (data[(3 + i) % size] & 1)));
    }

    bit(&w, 0);              /* num_ref_idx_active_override_flag */
    ue(&w, 0);               /* five_minus_max_num_merge_cand */
    ue(&w, 0);               /* signed slice_qp_delta = 0 */

    /* Keep unmodified fuzz bytes in the constructed sample as well. */
    for (size_t i = 0; i < size && i < 2048; i++) bits(&w, data[i], 8);
    trailing(&w);
    return nal_from_rbsp(out, capacity, 0x02, &w); /* TRAIL_R */
}

static void raw(FileWriter *w, const void *p, size_t n)
{
    if (n > sizeof(w->bytes) - w->size) {
        w->failed = 1;
        return;
    }
    memcpy(w->bytes + w->size, p, n);
    w->size += n;
}

static void b8(FileWriter *w, uint8_t v) { raw(w, &v, 1); }

static void b16(FileWriter *w, uint16_t v)
{
    b8(w, (uint8_t)(v >> 8));
    b8(w, (uint8_t)v);
}

static void b32(FileWriter *w, uint32_t v)
{
    b8(w, (uint8_t)(v >> 24));
    b8(w, (uint8_t)(v >> 16));
    b8(w, (uint8_t)(v >> 8));
    b8(w, (uint8_t)v);
}

static void patch32(FileWriter *w, size_t at, uint32_t v)
{
    if (at + 4 > w->size) {
        w->failed = 1;
        return;
    }
    w->bytes[at] = (uint8_t)(v >> 24);
    w->bytes[at + 1] = (uint8_t)(v >> 16);
    w->bytes[at + 2] = (uint8_t)(v >> 8);
    w->bytes[at + 3] = (uint8_t)v;
}

static size_t box(FileWriter *w, const char name[4])
{
    size_t at = w->size;
    b32(w, 0);
    raw(w, name, 4);
    return at;
}

static void endbox(FileWriter *w, size_t at)
{
    if (w->size - at > UINT32_MAX) w->failed = 1;
    else patch32(w, at, (uint32_t)(w->size - at));
}

static void zeroes(FileWriter *w, size_t n)
{
    static const uint8_t z[32] = {0};
    while (n) {
        size_t step = n < sizeof(z) ? n : sizeof(z);
        raw(w, z, step);
        n -= step;
    }
}

static void matrix(FileWriter *w)
{
    b32(w, 0x00010000);
    b32(w, 0);
    b32(w, 0);
    b32(w, 0);
    b32(w, 0x00010000);
    b32(w, 0);
    b32(w, 0);
    b32(w, 0);
    b32(w, 0x40000000);
}

static void config_array(FileWriter *w, uint8_t type,
                         const uint8_t *nal, size_t length)
{
    b8(w, (uint8_t)(0x80 | type));
    b16(w, 1);
    b16(w, (uint16_t)length);
    raw(w, nal, length);
}

static void sample_nal(FileWriter *w, const uint8_t *nal, size_t length)
{
    b32(w, (uint32_t)length);
    raw(w, nal, length);
}

static size_t make_mp4(FileWriter *w, const uint8_t *data, size_t size)
{
    uint8_t vps[256], sps[256], pps[256], slice[8192];
    size_t nv = make_vps(vps, sizeof(vps));
    size_t ns = make_sps(sps, sizeof(sps));
    size_t np = make_pps(pps, sizeof(pps));
    size_t nl = make_slice(slice, sizeof(slice), data, size);
    size_t at, stco_offset, sample_size;

    if (!nv || !ns || !np || !nl) return 0;
    sample_size = 16 + nv + ns + np + nl;

    at = box(w, "ftyp");
    raw(w, "isom", 4);
    b32(w, 0);
    raw(w, "isomiso6mp41", 12);
    endbox(w, at);

    at = box(w, "moov");
    {
        size_t mvhd = box(w, "mvhd");
        b32(w, 0);
        b32(w, 0); b32(w, 0); b32(w, 1000); b32(w, 1000);
        b32(w, 0x00010000); b16(w, 0x0100); b16(w, 0);
        zeroes(w, 8);
        matrix(w);
        zeroes(w, 24);
        b32(w, 2);
        endbox(w, mvhd);
    }
    {
        size_t trak = box(w, "trak");
        size_t tkhd = box(w, "tkhd");
        b32(w, 7);
        b32(w, 0); b32(w, 0); b32(w, 1); b32(w, 0);
        b32(w, 1000);
        zeroes(w, 8);
        b16(w, 0); b16(w, 0); b16(w, 0); b16(w, 0);
        matrix(w);
        b32(w, 64u << 16); b32(w, 64u << 16);
        endbox(w, tkhd);
        {
            size_t mdia = box(w, "mdia");
            size_t mdhd = box(w, "mdhd");
            b32(w, 0);
            b32(w, 0); b32(w, 0); b32(w, 1000); b32(w, 1000);
            b16(w, 0x55c4); b16(w, 0);
            endbox(w, mdhd);
            {
                size_t hdlr = box(w, "hdlr");
                b32(w, 0); b32(w, 0);
                raw(w, "vide", 4);
                zeroes(w, 12);
                raw(w, "HEVC", 5);
                endbox(w, hdlr);
            }
            {
                size_t minf = box(w, "minf");
                size_t vmhd = box(w, "vmhd");
                b32(w, 1); zeroes(w, 8);
                endbox(w, vmhd);
                {
                    size_t dinf = box(w, "dinf");
                    size_t dref = box(w, "dref");
                    size_t url;
                    b32(w, 0); b32(w, 1);
                    url = box(w, "url ");
                    b32(w, 1);
                    endbox(w, url);
                    endbox(w, dref);
                    endbox(w, dinf);
                }
                {
                    size_t stbl = box(w, "stbl");
                    size_t stsd = box(w, "stsd");
                    size_t entry, hvcc;
                    b32(w, 0); b32(w, 1);
                    entry = box(w, "hvc1");
                    zeroes(w, 6); b16(w, 1);
                    zeroes(w, 16);
                    b16(w, 64); b16(w, 64);
                    b32(w, 0x00480000); b32(w, 0x00480000);
                    b32(w, 0); b16(w, 1);
                    zeroes(w, 32);
                    b16(w, 24); b16(w, 0xffff);
                    hvcc = box(w, "hvcC");
                    b8(w, 1); b8(w, 1);
                    b32(w, 0x60000000);
                    zeroes(w, 6);
                    b8(w, 120);
                    b16(w, 0xf000);
                    b8(w, 0xfc);
                    b8(w, 0xfd);
                    b8(w, 0xf8); b8(w, 0xf8);
                    b16(w, 0);
                    b8(w, 0x0f);        /* four-byte NAL lengths */
                    b8(w, 3);
                    config_array(w, 32, vps, nv);
                    config_array(w, 33, sps, ns);
                    config_array(w, 34, pps, np);
                    endbox(w, hvcc);
                    endbox(w, entry);
                    endbox(w, stsd);
                    {
                        size_t stts = box(w, "stts");
                        b32(w, 0); b32(w, 1); b32(w, 1); b32(w, 1000);
                        endbox(w, stts);
                    }
                    {
                        size_t stsc = box(w, "stsc");
                        b32(w, 0); b32(w, 1);
                        b32(w, 1); b32(w, 1); b32(w, 1);
                        endbox(w, stsc);
                    }
                    {
                        size_t stsz = box(w, "stsz");
                        b32(w, 0); b32(w, 0); b32(w, 1);
                        b32(w, (uint32_t)sample_size);
                        endbox(w, stsz);
                    }
                    {
                        size_t stco = box(w, "stco");
                        b32(w, 0); b32(w, 1);
                        stco_offset = w->size;
                        b32(w, 0);
                        endbox(w, stco);
                    }
                    {
                        size_t stss = box(w, "stss");
                        b32(w, 0); b32(w, 1); b32(w, 1);
                        endbox(w, stss);
                    }
                    endbox(w, stbl);
                }
                endbox(w, minf);
            }
            endbox(w, mdia);
        }
        endbox(w, trak);
    }
    endbox(w, at);

    at = box(w, "mdat");
    patch32(w, stco_offset, (uint32_t)w->size);
    sample_nal(w, vps, nv);
    sample_nal(w, sps, ns);
    sample_nal(w, pps, np);
    sample_nal(w, slice, nl);
    endbox(w, at);
    return w->failed ? 0 : w->size;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256], mp4name[256], drmname[256], cenc_filter[512];
    GF_Err e;
    GF_FilterSession *fs;
    FILE *fp;

    if (size < 3 || size > 1024 * 1024) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(mp4name, "/tmp/libfuzzer-cenc.%d.mp4", getpid());
    sprintf(drmname, "/tmp/libfuzzer-cenc.%d.xml", getpid());

    static int initialized;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    /* Exercise the HEVC CENC clear-byte route before the anchored inspect
     * route. The DRM configuration supplies the encryption metadata; the
     * constructed hvc1 sample supplies fuzzed explicit slice RPS counts. */
    FileWriter *mp4 = calloc(1, sizeof(*mp4));
    if (mp4) {
        size_t mp4_size = make_mp4(mp4, data, size);
        if (mp4_size) {
            fp = fopen(mp4name, "wb");
            if (fp) {
                int written = fwrite(mp4->bytes, mp4_size, 1, fp) == 1;
                fclose(fp);
                if (written) {
                    fp = fopen(drmname, "wb");
                    if (fp) {
                        static const char drm[] =
                            "<?xml version=\"1.0\"?>"
                            "<GPACDRM type=\"CENC AES-CTR\">"
                            "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
                            "IV_size=\"8\" first_IV=\"0x0000000000000000\" "
                            "KID=\"0x00112233445566778899AABBCCDDEEFF\" "
                            "key=\"0x00112233445566778899AABBCCDDEEFF\"/>"
                            "</GPACDRM>";
                        int configured = fwrite(drm, sizeof(drm) - 1, 1, fp) == 1;
                        fclose(fp);
                        if (configured) {
                            fs = gf_fs_new_defaults(0);
                            if (fs) {
                                gf_fs_load_source(fs, mp4name, NULL, NULL, &e);
                                snprintf(cenc_filter, sizeof(cenc_filter),
                                         "cenc:cfile=%s", drmname);
                                gf_fs_load_filter(fs, cenc_filter, &e);
                                gf_fs_load_filter(fs, "inspect", &e);
                                gf_fs_run(fs);
                                gf_fs_del(fs);
                            }
                        }
                    }
                }
            }
        }
        free(mp4);
    }
    unlink(drmname);
    unlink(mp4name);

    /* Preserve the reference harness's exact bytes-to-source mapping. */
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