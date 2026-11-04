#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Sibling-route harness for the gf_hevc_compute_ref_list / hevc_parse_short_term_ref_pic_set
 * region. The reference harness drove the PoC through:
 *     gf_fs_load_source(...) -> inspect:deep:analyze=bs -> gf_fs_run
 *
 * We keep the SAME bytes-to-API mapping (write the fuzz input verbatim to a temp
 * file and let gf_fs_load_source probe it), so the recorded PoC remains a valid seed
 * and still flows into gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list.
 *
 * We open a NEW ROUTE by:
 *   1) using a different inspect option path (allp + fmt driven, and a second pass
 *      with the reframer in front) so the NALUs are re-parsed through the
 *      naludmx path as well as the inspect path;
 *   2) calling gf_fs_stop (an uncovered public entry point) which also drives
 *      gf_fs_thread_proc, exercising the session teardown route distinct from the
 *      plain gf_fs_run-only path the reference harness uses.
 *
 * All calls are against the real public filter API declared in <gpac/filters.h>;
 * we never re-implement any parsing and never touch internal HEVC types.
 */

static void run_graph(const char *filename, const char *insp_args, Bool use_reframer)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (!src) {
        gf_fs_del(fs);
        return;
    }

    /* Optionally insert a NALU reframer in the chain to drive a different
       parse entry (naludmx) over the same bytes before inspection. */
    if (use_reframer) {
        GF_Filter *rf = gf_fs_load_filter(fs, "rfnalu", &e);
        (void) rf;
    }

    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    (void) insp;

    gf_fs_run(fs);

    /* New route: explicit stop drives gf_fs_stop -> gf_fs_thread_proc teardown. */
    gf_fs_stop(fs);

    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];

    if (size < 4) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Route A: deep bitstream analysis (the anchored path, same as reference
       but preceded by a reframer to vary the NALU delivery). */
    run_graph(filename, "inspect:deep:analyze=bs", GF_TRUE);

    /* Route B: alternate inspect configuration driving the full-parse path
       (full packet dump, all properties) which exercises
       gf_inspect_dump_nalu_internal with a different full_bs_dump value. */
    run_graph(filename, "inspect:deep:analyze=on:allp:fmt", GF_FALSE);

    unlink(filename);
    return 0;
}