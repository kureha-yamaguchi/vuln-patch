#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <gpac/bitstream.h>
#include <gpac/internal/media_dev.h>

/* Direct route: scan the raw fuzz bytes for Annex-B NAL units and feed each
 * one to the HEVC parser with full slice header parsing enabled (the same
 * mode inspect's analyze=bs path turns on), so the ref-list computation is
 * exercised on SPS/PPS/slice state built straight from the input, without the
 * filter graph. */
static void direct_hevc_parse(const uint8_t *data, size_t size)
{
    HEVCState *hevc;
    GF_BitStream *bs;
    size_t i, start = 0;
    int have_start = 0;

    if (size < 6) return;
    hevc = (HEVCState *) calloc(1, sizeof(HEVCState));
    if (!hevc) return;
    hevc->full_slice_header_parse = GF_TRUE;

    bs = gf_bs_new((const u8 *) data, size, GF_BITSTREAM_READ);
    if (!bs) { free(hevc); return; }

    i = 0;
    while (i + 3 <= size) {
        int sc = 0;
        if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) sc = 3;
        if (sc || i + 3 == size) {
            size_t end = sc ? i : size;
            /* trim trailing zero of 4-byte start code */
            if (sc && end > start && data[end-1] == 0) end--;
            if (have_start && end > start + 1) {
                u8 *nal = (u8 *) data + start;
                u32 nal_size = (u32) (end - start);
                u8 type = (nal[0] >> 1) & 0x3F;
                u8 nut = 0, tid = 0, lid = 0;

                /* parameter-set side route first */
                if (type == GF_HEVC_NALU_VID_PARAM) gf_hevc_read_vps(nal, nal_size, hevc);
                else if (type == GF_HEVC_NALU_SEQ_PARAM) gf_hevc_read_sps(nal, nal_size, hevc);
                else if (type == GF_HEVC_NALU_PIC_PARAM) gf_hevc_read_pps(nal, nal_size, hevc);

                gf_bs_reassign_buffer(bs, nal, nal_size);
                gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
            }
            if (sc) {
                start = i + 3;
                have_start = 1;
                i += 3;
                continue;
            }
        }
        i++;
    }

    gf_bs_del(bs);
    free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    /* new route: raw HEVC parsing on the same bytes */
    direct_hevc_parse(data, size);

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;
    /* analyze=full: bitstream analysis with bit sizes logged (dump_bits path) */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=full", &e);
    (void) insp;
    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}