#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Route A (new): inspect in "analyze=on" mode, explicitly linked to the source
 * with gf_filter_set_source. When not in test mode this sets
 * hevc->full_slice_header_parse and goes through gf_hevc_parse_nalu(), which
 * wraps the buffer in its own bitstream. That is a different call path into
 * gf_hevc_parse_nalu_bs / gf_hevc_compute_ref_list from the bs-logger path.
 *
 * Route B (reference mapping, unchanged): inspect:deep:analyze=bs on the same
 * file, as the reference harness does. This keeps the recorded PoC valid.
 */
static void run_session(const char *filename, const char *insp_args, int link_explicit)
{
    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);

    if (link_explicit && src && insp) {
        gf_filter_set_source(insp, src, NULL);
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

    /* Route A: analyze=on -> gf_hevc_parse_nalu -> gf_hevc_parse_nalu_bs -> compute_ref_list */
    run_session(filename, "inspect:deep:analyze=on", 1);

    /* Route B: the reference byte-to-API mapping (analyze=bs) */
    run_session(filename, "inspect:deep:analyze=bs", 0);

    unlink(filename);
    return 0;
}