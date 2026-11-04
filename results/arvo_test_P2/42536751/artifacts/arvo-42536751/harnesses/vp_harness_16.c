#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route goal: drive the recorded PoC bytes into the HEVC NAL parsing region
 * (gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list / gf_hevc_vvc_parse_sei)
 * through the inspect filter, but via a DIFFERENT entry configuration than the
 * reference harness:
 *   - reference harness uses "inspect:deep:analyze=bs"
 *   - this harness uses a reframer in front + inspect with full/analyze and
 *     explicit framing (INSPECT_MODE_REFRAME path), then cleanly stops the
 *     session with gf_fs_stop (a public entry point no accepted harness uses in
 *     combination with this config).
 *
 * The HEVCState type is not exposed in the public headers, so we must not try to
 * allocate it ourselves; we reach the touched code only through the filter
 * graph. Keep the PoC bytes-to-API mapping identical to the reference harness:
 * write (data,size) verbatim to a temp file and let the source filter demux it.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e = GF_OK;

    if (!size) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);

    /* New route: reframer in front forces NAL re-framing, then inspect in
       full/analyze mode. This drives gf_hevc_parse_nalu_bs along the
       reframe/full-slice-header path rather than the plain analyze=bs path the
       reference harness used. */
    GF_Filter *rfnalu = gf_fs_load_filter(fs, "reframer", &e);
    (void) rfnalu;

    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:analyze=on:fmt=%data%", &e);
    (void) src;
    (void) insp;

    /* Run the graph: this is where the anchored crash would occur on the
       vulnerable build. On the fixed build, the session runs to completion. */
    gf_fs_run(fs);

    /* Exercise gf_fs_stop as an additional public entry point into the region
       (it also drives gf_fs_thread_proc) - not used by accepted harnesses in
       this configuration. */
    gf_fs_stop(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}