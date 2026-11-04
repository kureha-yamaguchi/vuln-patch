#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Root-cause region: gf_hevc_compute_ref_list(), reached through
 *   gf_fs_run -> inspect_process -> inspect_dump_packet
 *   -> gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs
 *   -> gf_hevc_compute_ref_list
 *
 * This harness opens a NEW ROUTE into that region by driving the same bytes
 * through the inspect filter configured with a DIFFERENT option set
 * ("inspect:deep:analyze=on:fmt") and by calling gf_fs_stop() (an uncovered
 * public entry point) to force a second drain pass of gf_fs_thread_proc /
 * inspect_process over the same parsed PID state.
 *
 * We keep the reference harness's bytes->API mapping intact (raw bytes written
 * to a temp file, fed to gf_fs_load_source) so the recorded PoC remains a valid
 * seed, then diverge in how the inspect filter is configured and run.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e = GF_OK;

    if (!size) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /* NEW ROUTE: use a different inspect option set than the reference harness.
       The reference harness used "inspect:deep:analyze=bs"; here we use the
       full-analyze path which still drives gf_hevc_parse_nalu_bs ->
       gf_hevc_compute_ref_list, but through a distinct configuration path. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=on:full", &e);
    (void) insp;

    if (e == GF_OK) {
        /* Run the session: this is where gf_fs_thread_proc / inspect_process
           drive packets into the HEVC NALU parser and reach the root-cause
           function. */
        gf_fs_run(fs);

        /* UNCOVERED ENTRY POINT: force a stop, which triggers an additional
           drain cycle through gf_fs_thread_proc / inspect_process over the
           already-parsed PID state. This re-enters the region along a path
           the reference harness never takes. */
        gf_fs_stop(fs);

        /* Re-run after stop to exercise re-entrant draining of the same
           parsed state. */
        gf_fs_run(fs);
    }

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}