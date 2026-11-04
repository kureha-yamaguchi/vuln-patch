#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Route: file source -> (probed demux / NALU reframer) -> inspect filter with
 * bitstream analysis. In analyze mode, gf_inspect_dump_nalu_internal sets
 * hevc->full_slice_header_parse and calls gf_hevc_parse_nalu_bs. That goes
 * through hevc_parse_slice_segment, which uses
 * hevc_parse_short_term_ref_pic_set, and then gf_hevc_compute_ref_list.
 *
 * Pass 1 keeps the reference mapping (analyze=bs) so the recorded PoC stays a
 * valid seed. Pass 2 drives the same file through the bit-level analyzer
 * (analyze=full, XML output, CRC). That reuses the same HEVC state machine on
 * a fresh session, with per-pid bitstream reuse and different output paths.
 */

static void run_session(const char *filename, const char *insp_args)
{
    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (!src) {
        gf_fs_del(fs);
        return;
    }
    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    if (!insp) {
        gf_fs_del(fs);
        return;
    }
    gf_fs_run(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Anchor: same mapping as the reference harness (full slice header parse
     * enabled via bitstream analysis). */
    run_session(filename, "inspect:deep:analyze=bs");

    /* Explore: bit-level analysis, XML output, CRC dumping. This takes a
     * different full_bs_dump value through the same NAL parsing path. */
    run_session(filename, "inspect:deep:analyze=full:xml:crc");

    unlink(filename);
    return 0;
}