#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H2: HEVC non-analyze full-parse inspect path.
 *
 * The reference harness loads the fuzz bytes as a source file and runs an
 * "inspect:deep:analyze=bs" filter, which drives the HEVC bitstream dump path
 * (gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list).
 *
 * This harness keeps the EXACT byte-to-API mapping (bytes -> temp file ->
 * gf_fs_load_source), so the recorded PoC is still a valid seed, but it loads
 * the inspect filter WITHOUT analyze=bs. In gf_inspect_dump_nalu_internal this
 * makes full_bs_dump < INSPECT_ANALYZE_BS; when test mode is off and deep dump
 * is enabled, full_parse becomes GF_TRUE, which sets hevc->full_slice_header_parse
 * and routes through gf_hevc_parse_nalu() (the H2 sibling entry), which still
 * runs the same unbounded compute-ref-list logic on attacker-controlled RPS.
 *
 * We run a couple of inspect configurations per input, all taking the same
 * source bytes, so the fuzzer's mutations explore both the full_parse path and
 * the analyze=bs anchor path through the same parsed state.
 */

static void run_one(const char *filename, const char *insp_args)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void)src;
    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    (void)insp;

    gf_fs_run(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /*
     * H2 primary route: inspect with deep full dump but NOT analyze=bs.
     * full_bs_dump < INSPECT_ANALYZE_BS and (when not test-mode) full_parse=GF_TRUE,
     * so gf_inspect_dump_nalu_internal calls gf_hevc_parse_nalu(), which internally
     * runs gf_hevc_compute_ref_list with unbounded RPS/ref-idx counts.
     *
     * "all" forces the full packet dump path (ctx->full), and the deep flag makes
     * the per-NALU dump run.
     */
    run_one(filename, "inspect:deep:full:allp:fmt=%data%");

    /* Alternative full-dump spelling to robustly hit the full_parse branch. */
    run_one(filename, "inspect:deep:full");

    /* Anchor route (same as reference) so the PoC's original site is still exercised. */
    run_one(filename, "inspect:deep:analyze=bs");

    unlink(filename);
    return 0;
}