#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/internal/media_dev.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

void gf_inspect_dump_nalu(FILE *dump, u8 *ptr, u32 ptr_size, Bool is_svc, HEVCState *hevc, AVCState *avc, VVCState *vvc, u32 nalh_size, Bool dump_crc, Bool is_encrypted);

static void dump_one(FILE *out, HEVCState *hevc, const uint8_t *p, size_t len)
{
    if (!len || len > 0x1000000) return;
    u8 *buf = (u8 *)malloc(len);
    if (!buf) return;
    memcpy(buf, p, len);
    /* force full slice header parse so ref list computation runs */
    hevc->full_slice_header_parse = GF_TRUE;
    gf_inspect_dump_nalu(out, buf, (u32)len, GF_FALSE, hevc, NULL, NULL, 4, GF_TRUE, GF_FALSE);
    free(buf);
}

static size_t find_sc(const uint8_t *d, size_t size, size_t from, size_t *sc_len)
{
    size_t i;
    for (i = from; i + 3 <= size; i++) {
        if (d[i] == 0 && d[i+1] == 0) {
            if (d[i+2] == 1) { *sc_len = 3; return i; }
            if (i + 4 <= size && d[i+2] == 0 && d[i+3] == 1) { *sc_len = 4; return i; }
        }
    }
    *sc_len = 0;
    return size;
}

static void direct_route(const uint8_t *data, size_t size)
{
    FILE *out = fopen("/dev/null", "w");
    if (!out) return;
    HEVCState *hevc = (HEVCState *)calloc(1, sizeof(HEVCState));
    if (!hevc) { fclose(out); return; }

    size_t sc_len = 0;
    size_t pos = find_sc(data, size, 0, &sc_len);
    if (pos < size) {
        /* Annex-B */
        while (pos < size) {
            size_t start = pos + sc_len;
            size_t nsc_len = 0;
            size_t next = find_sc(data, size, start, &nsc_len);
            if (next > start) dump_one(out, hevc, data + start, next - start);
            pos = next;
            sc_len = nsc_len;
        }
    } else {
        /* 4-byte length prefixed */
        size_t off = 0;
        while (off + 4 <= size) {
            u32 l = ((u32)data[off] << 24) | ((u32)data[off+1] << 16) | ((u32)data[off+2] << 8) | data[off+3];
            off += 4;
            if (!l || l > size - off) break;
            dump_one(out, hevc, data + off, l);
            off += l;
        }
    }
    free(hevc);
    fclose(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (size < 4) return 0;

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* new route: public gf_inspect_dump_nalu over carved NAL units */
    direct_route(data, size);

    /* reference route through the filter session */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        (void)src; (void)insp;
        gf_fs_run(fs);
        gf_fs_stop(fs);
        gf_fs_del(fs);
    }
    unlink(filename);
    return 0;
}