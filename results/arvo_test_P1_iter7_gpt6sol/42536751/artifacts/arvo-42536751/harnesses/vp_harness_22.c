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
    int bad;
} Out;

static void byte(Out *o, uint32_t v)
{
    if (o->n >= o->cap) {
        o->bad = 1;
        return;
    }
    o->p[o->n++] = (uint8_t)v;
}

static void be16(Out *o, uint32_t v)
{
    byte(o, v >> 8);
    byte(o, v);
}

static void be32(Out *o, uint32_t v)
{
    byte(o, v >> 24);
    byte(o, v >> 16);
    byte(o, v >> 8);
    byte(o, v);
}

static void zeros(Out *o, size_t count)
{
    while (count--) byte(o, 0);
}

static void bytes(Out *o, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) byte(o, p[i]);
}

static size_t box(Out *o, const char *type)
{
    size_t start = o->n;
    be32(o, 0);
    bytes(o, (const uint8_t *)type, 4);
    return start;
}

static void endbox(Out *o, size_t start)
{
    uint32_t len;
    if (o->bad || start + 8 > o->n || o->n - start > UINT32_MAX) {
        o->bad = 1;
        return;
    }
    len = (uint32_t)(o->n - start);
    o->p[start] = (uint8_t)(len >> 24);
    o->p[start + 1] = (uint8_t)(len >> 16);
    o->p[start + 2] = (uint8_t)(len >> 8);
    o->p[start + 3] = (uint8_t)len;
}

typedef struct {
    Out out;
    unsigned bit;
} RBSP;

static void bits(RBSP *r, uint32_t value, unsigned count)
{
    while (count--) {
        if (!r->bit) byte(&r->out, 0);
        if (!r->out.bad && ((value >> count) & 1))
            r->out.p[r->out.n - 1] |= (uint8_t)(0x80u >> r->bit);
        r->bit = (r->bit + 1) & 7;
    }
}

static void ue(RBSP *r, uint32_t value)
{
    uint32_t code = value + 1;
    unsigned width = 0, i;
    for (i = code; i; i >>= 1) ++width;
    bits(r, 0, width - 1);
    bits(r, code, width);
}

static void trailing(RBSP *r)
{
    bits(r, 1, 1);
    while (r->bit) bits(r, 0, 1);
}

static void profile(RBSP *r)
{
    bits(r, 1, 8);           /* Main profile */
    bits(r, 0x60000000, 32); /* compatibility */
    bits(r, 0, 32);
    bits(r, 0, 16);          /* constraint flags */
    bits(r, 120, 8);
}

static size_t make_vps(uint8_t *dst, size_t cap)
{
    RBSP r = {{dst, 0, cap, 0}, 0};
    bits(&r, 0x4001, 16);
    bits(&r, 0, 4);
    bits(&r, 1, 1);
    bits(&r, 1, 1);
    bits(&r, 0, 6);
    bits(&r, 0, 3);
    bits(&r, 1, 1);
    bits(&r, 0xffff, 16);
    profile(&r);
    bits(&r, 0, 1);
    ue(&r, 1);
    ue(&r, 0);
    ue(&r, 0);
    bits(&r, 0, 6);
    ue(&r, 0);
    bits(&r, 0, 1);
    bits(&r, 0, 1);
    trailing(&r);
    return r.out.bad ? 0 : r.out.n;
}

static size_t make_sps(uint8_t *dst, size_t cap)
{
    RBSP r = {{dst, 0, cap, 0}, 0};
    bits(&r, 0x4201, 16);
    bits(&r, 0, 4);
    bits(&r, 0, 3);
    bits(&r, 1, 1);
    profile(&r);
    ue(&r, 0);  /* SPS ID */
    ue(&r, 1);  /* 4:2:0 */
    ue(&r, 64);
    ue(&r, 64);
    bits(&r, 0, 1); /* no conformance window */
    ue(&r, 0);
    ue(&r, 0);
    ue(&r, 4);      /* eight-bit POC LSB */
    bits(&r, 0, 1); /* sub-layer ordering */
    ue(&r, 1);
    ue(&r, 0);
    ue(&r, 0);
    ue(&r, 0);
    ue(&r, 3);
    ue(&r, 0);
    ue(&r, 3);
    ue(&r, 0);
    ue(&r, 0);
    bits(&r, 0, 1); /* scaling lists */
    bits(&r, 0, 1); /* AMP */
    bits(&r, 0, 1); /* SAO */
    bits(&r, 0, 1); /* PCM */
    ue(&r, 0);      /* RPS is supplied by the slice, not the SPS */
    bits(&r, 0, 1); /* long-term references */
    bits(&r, 0, 1); /* temporal MVP */
    bits(&r, 0, 1); /* strong intra smoothing */
    bits(&r, 0, 1); /* VUI */
    bits(&r, 0, 1); /* extensions */
    trailing(&r);
    return r.out.bad ? 0 : r.out.n;
}

static size_t make_pps(uint8_t *dst, size_t cap)
{
    RBSP r = {{dst, 0, cap, 0}, 0};
    bits(&r, 0x4401, 16);
    ue(&r, 0);
    ue(&r, 0);
    bits(&r, 0, 1); /* dependent slices */
    bits(&r, 0, 1); /* output flag */
    bits(&r, 0, 3); /* extra slice header bits */
    bits(&r, 0, 1); /* sign-data hiding */
    bits(&r, 0, 1); /* CABAC init */
    ue(&r, 0);      /* default L0 references minus one */
    ue(&r, 0);
    ue(&r, 0);      /* signed init QP offset, zero */
    bits(&r, 0, 1); /* constrained intra */
    bits(&r, 0, 1); /* transform skip */
    bits(&r, 0, 1); /* CU QP delta */
    ue(&r, 0);
    ue(&r, 0);      /* signed chroma offsets, zero */
    bits(&r, 0, 1); /* slice chroma offsets */
    bits(&r, 0, 1); /* weighted prediction */
    bits(&r, 0, 1); /* weighted biprediction */
    bits(&r, 0, 1); /* transquant bypass */
    bits(&r, 0, 1); /* tiles */
    bits(&r, 0, 1); /* entropy coding sync */
    bits(&r, 0, 1); /* loop filter across slices */
    bits(&r, 0, 1); /* deblocking filter controls */
    bits(&r, 0, 1); /* PPS scaling lists */
    bits(&r, 0, 1); /* reference-list modification */
    ue(&r, 0);
    bits(&r, 0, 1); /* slice header extensions */
    bits(&r, 0, 1); /* PPS extensions */
    trailing(&r);
    return r.out.bad ? 0 : r.out.n;
}

static size_t make_slice(uint8_t *dst, size_t cap,
                         const uint8_t *data, size_t size)
{
    RBSP r = {{dst, 0, cap, 0}, 0};
    unsigned negative = data[0], positive = data[1];
    unsigned i;

    bits(&r, 0x0201, 16); /* TRAIL_R */
    bits(&r, 1, 1);       /* first slice in picture */
    ue(&r, 0);            /* PPS ID */
    ue(&r, 1);            /* P slice */
    bits(&r, data[2], 8);

    /* Explicit slice-header RPS. Neither count is reduced to the size of
       the parser's fixed arrays: all 256 values of each byte are fuzzed. */
    ue(&r, negative);
    ue(&r, positive);
    for (i = 0; i < negative + positive; ++i) {
        ue(&r, 0); /* delta_poc_s0/s1_minus1 */
        bits(&r, data[3 + i % (size - 3)] & 1, 1);
    }

    bits(&r, 0, 1); /* default active reference counts */
    ue(&r, 0);      /* five_minus_max_num_merge_cand */
    ue(&r, 0);      /* signed slice_qp_delta, zero */
    trailing(&r);
    return r.out.bad ? 0 : r.out.n;
}

static void matrix(Out *o)
{
    be32(o, 0x10000); be32(o, 0);       be32(o, 0);
    be32(o, 0);       be32(o, 0x10000); be32(o, 0);
    be32(o, 0);       be32(o, 0);       be32(o, 0x40000000);
}

static void hvcc_array(Out *o, uint8_t type,
                       const uint8_t *nal, size_t len)
{
    byte(o, 0x80 | type);
    be16(o, 1);
    be16(o, (uint32_t)len);
    bytes(o, nal, len);
}

static int make_mp4(Out *o, const uint8_t *vps, size_t nv,
                    const uint8_t *sps, size_t ns,
                    const uint8_t *pps, size_t np,
                    const uint8_t *slice, size_t nl)
{
    size_t ftyp, moov, mvhd, trak, tkhd, mdia, mdhd, hdlr;
    size_t minf, vmhd, dinf, dref, url, stbl, stsd, hvc1;
    size_t hvcc, stts, stsc, stsz, stco, stss, mdat;
    size_t chunk_patch, chunk_offset;
    uint32_t sample_size = (uint32_t)(16 + nv + ns + np + nl);
    static const uint8_t name[32] = {0};
    const uint8_t *nals[4] = {vps, sps, pps, slice};
    size_t lengths[4] = {nv, ns, np, nl};
    unsigned i;

    ftyp = box(o, "ftyp");
    bytes(o, (const uint8_t *)"isom", 4);
    be32(o, 0x200);
    bytes(o, (const uint8_t *)"isomiso6mp41", 12);
    endbox(o, ftyp);

    moov = box(o, "moov");
    mvhd = box(o, "mvhd");
    be32(o, 0);
    zeros(o, 8);
    be32(o, 1000);
    be32(o, 40);
    be32(o, 0x10000);
    be16(o, 0x100);
    zeros(o, 10);
    matrix(o);
    zeros(o, 24);
    be32(o, 2);
    endbox(o, mvhd);

    trak = box(o, "trak");
    tkhd = box(o, "tkhd");
    be32(o, 7);
    zeros(o, 8);
    be32(o, 1);
    be32(o, 0);
    be32(o, 40);
    zeros(o, 8);
    be16(o, 0);
    be16(o, 0);
    be16(o, 0);
    be16(o, 0);
    matrix(o);
    be32(o, 64 << 16);
    be32(o, 64 << 16);
    endbox(o, tkhd);

    mdia = box(o, "mdia");
    mdhd = box(o, "mdhd");
    be32(o, 0);
    zeros(o, 8);
    be32(o, 1000);
    be32(o, 40);
    be16(o, 0x55c4); /* und */
    be16(o, 0);
    endbox(o, mdhd);

    hdlr = box(o, "hdlr");
    be32(o, 0);
    be32(o, 0);
    bytes(o, (const uint8_t *)"vide", 4);
    zeros(o, 12);
    bytes(o, (const uint8_t *)"VideoHandler", 13);
    endbox(o, hdlr);

    minf = box(o, "minf");
    vmhd = box(o, "vmhd");
    be32(o, 1);
    zeros(o, 8);
    endbox(o, vmhd);

    dinf = box(o, "dinf");
    dref = box(o, "dref");
    be32(o, 0);
    be32(o, 1);
    url = box(o, "url ");
    be32(o, 1);
    endbox(o, url);
    endbox(o, dref);
    endbox(o, dinf);

    stbl = box(o, "stbl");
    stsd = box(o, "stsd");
    be32(o, 0);
    be32(o, 1);
    hvc1 = box(o, "hvc1");
    zeros(o, 6);
    be16(o, 1);
    zeros(o, 16);
    be16(o, 64);
    be16(o, 64);
    be32(o, 0x480000);
    be32(o, 0x480000);
    be32(o, 0);
    be16(o, 1);
    bytes(o, name, sizeof(name));
    be16(o, 0x18);
    be16(o, 0xffff);

    hvcc = box(o, "hvcC");
    byte(o, 1);
    byte(o, 1);
    be32(o, 0x60000000);
    zeros(o, 6);
    byte(o, 120);
    be16(o, 0xf000);
    byte(o, 0xfc);
    byte(o, 0xfd);
    byte(o, 0xf8);
    byte(o, 0xf8);
    be16(o, 0);
    byte(o, 0x0f); /* four-byte NAL lengths */
    byte(o, 3);
    hvcc_array(o, 32, vps, nv);
    hvcc_array(o, 33, sps, ns);
    hvcc_array(o, 34, pps, np);
    endbox(o, hvcc);
    endbox(o, hvc1);
    endbox(o, stsd);

    stts = box(o, "stts");
    be32(o, 0); be32(o, 1); be32(o, 1); be32(o, 40);
    endbox(o, stts);
    stsc = box(o, "stsc");
    be32(o, 0); be32(o, 1);
    be32(o, 1); be32(o, 1); be32(o, 1);
    endbox(o, stsc);
    stsz = box(o, "stsz");
    be32(o, 0); be32(o, 0); be32(o, 1); be32(o, sample_size);
    endbox(o, stsz);
    stco = box(o, "stco");
    be32(o, 0); be32(o, 1);
    chunk_patch = o->n;
    be32(o, 0);
    endbox(o, stco);
    stss = box(o, "stss");
    be32(o, 0); be32(o, 1); be32(o, 1);
    endbox(o, stss);
    endbox(o, stbl);
    endbox(o, minf);
    endbox(o, mdia);
    endbox(o, trak);
    endbox(o, moov);

    mdat = box(o, "mdat");
    chunk_offset = o->n;
    for (i = 0; i < 4; ++i) {
        be32(o, (uint32_t)lengths[i]);
        bytes(o, nals[i], lengths[i]);
    }
    endbox(o, mdat);
    if (o->bad || chunk_offset > UINT32_MAX) return 0;
    o->p[chunk_patch] = (uint8_t)(chunk_offset >> 24);
    o->p[chunk_patch + 1] = (uint8_t)(chunk_offset >> 16);
    o->p[chunk_patch + 2] = (uint8_t)(chunk_offset >> 8);
    o->p[chunk_patch + 3] = (uint8_t)chunk_offset;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    char filename[256], mp4name[256], drmname[256], cryptopt[512];
    uint8_t vps[128], sps[256], pps[128], slice[4096];
    size_t nv, ns, np, nl;
    Out mp4;
    FILE *fp;
    GF_Err e;
    GF_FilterSession *fs;

    if (size < 4 || size > 16384) return 0;
    if (!initialized) {
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        initialized = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    sprintf(mp4name, "/tmp/libfuzzer.%d.cenc.mp4", getpid());
    sprintf(drmname, "/tmp/libfuzzer.%d.cenc.xml", getpid());

    /* Preserve the reference target's exact bytes-to-source mapping. */
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    nv = make_vps(vps, sizeof(vps));
    ns = make_sps(sps, sizeof(sps));
    np = make_pps(pps, sizeof(pps));
    nl = make_slice(slice, sizeof(slice), data, size);
    mp4.p = (uint8_t *)malloc(65536);
    mp4.n = 0;
    mp4.cap = 65536;
    mp4.bad = 0;

    if (mp4.p && nv && ns && np && nl &&
        make_mp4(&mp4, vps, nv, sps, ns, np, slice, nl)) {
        fp = fopen(mp4name, "wb");
        if (fp) {
            int written = fwrite(mp4.p, mp4.n, 1, fp) == 1;
            fclose(fp);
            if (written) {
                fp = fopen(drmname, "wb");
                if (fp) {
                    static const char config[] =
                        "<GPACDRM type=\"CENC AES-CTR\">"
                        "<CrypTrack trackID=\"1\" IsEncrypted=\"1\" "
                        "IV_size=\"8\" first_IV=\"0x0000000000000000\" "
                        "KID=\"0x00112233445566778899aabbccddeeff\" "
                        "key=\"0x00112233445566778899aabbccddeeff\"/>"
                        "</GPACDRM>";
                    int configured =
                        fwrite(config, sizeof(config) - 1, 1, fp) == 1;
                    fclose(fp);

                    if (configured) {
                        /* Run the constructed HEVC sample through the CENC
                           encryption filter before the PoC's inspect path. */
                        fs = gf_fs_new_defaults(0);
                        if (fs) {
                            gf_fs_load_source(fs, mp4name, NULL, NULL, &e);
                            snprintf(cryptopt, sizeof(cryptopt),
                                     "cecrypt:cfile=%s", drmname);
                            gf_fs_load_filter(fs, cryptopt, &e);
                            gf_fs_load_filter(fs, "inspect", &e);
                            gf_fs_run(fs);
                            gf_fs_del(fs);
                        }
                    }
                }
            }
        }
    }

    free(mp4.p);
    unlink(mp4name);
    unlink(drmname);

    /* Keep the recorded seed anchored to its original unmodified input. */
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