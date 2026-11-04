#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route into gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list via the public
 * filter-session API, which is the only way to touch the HEVC parser without
 * the private av_parsers.h types (HEVCState) that are not in the public headers.
 *
 * Diversity vs. the reference harness:
 *   - uses a DIFFERENT inspect configuration string (full parse / allp / no fmt),
 *     which drives gf_inspect_dump_nalu_internal down the full_slice_header_parse
 *     path differently;
 *   - explicitly calls gf_fs_stop() (a route-in function not exercised together
 *     with this path by the reference harness) before teardown, re-entering the
 *     scheduler shutdown path after the parse has run.
 *
 * The PoC bytes are passed to gf_fs_load_source unchanged (same bytes-to-API
 * mapping as the reference harness: written to a temp file, loaded as source).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!size) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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

    e = GF_OK;
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void)src;

    /* Divergent inspect configuration: full slice-header parse through the
     * analyze-bs path, with all properties and packets dumped. This drives the
     * same NAL data into gf_hevc_parse_nalu_bs (and thus gf_hevc_compute_ref_list)
     * along a different option path than the reference harness. */
    GF_Filter *insp = gf_fs_load_filter(fs,
        "inspect:deep:analyze=on:full:allp:pcr", &e);
    (void)insp;

    /* Run the session: this is where the real parsing/region work happens. */
    gf_fs_run(fs);

    /* New route: explicitly stop (re-enters gf_fs_thread_proc via gf_fs_stop)
     * then run once more to flush any pending tasks on the same parsed state. */
    gf_fs_stop(fs);
    gf_fs_run(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}