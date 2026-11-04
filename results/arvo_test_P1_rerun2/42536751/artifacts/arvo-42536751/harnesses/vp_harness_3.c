#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Anchor: same bytes->API mapping as the reference harness (input written
 * verbatim to a temp file, loaded as a source, analysed by inspect with
 * deep:analyze=bs). This drives the PoC into gf_hevc_compute_ref_list.
 *
 * Exploration (runs fully on a fixed build):
 *  - explicit gf_fs_stop() flush of the session (another caller of
 *    gf_fs_thread_proc),
 *  - a second session using analyze=bits with xml output, which takes the
 *    INSPECT_ANALYZE_BS_BITS branch of gf_inspect_dump_nalu_internal. That
 *    branch reaches gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list with
 *    full_slice_header_parse set, together with the bit-level logger.
 *  - session introspection via gf_fs_get_filter_count().
 */

static void run_inspect(const char *filename, const char *insp_args, Bool do_stop)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    (void)src;
    (void)insp;

    gf_fs_run(fs);

    if (do_stop) {
        /* flush any remaining tasks through gf_fs_stop's thread proc path */
        (void)gf_fs_get_filter_count(fs);
        gf_fs_stop(fs);
    }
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

    /* 1) anchored route: identical to the reference harness */
    run_inspect(filename, "inspect:deep:analyze=bs", GF_TRUE);

    /* 2) sibling route: bit-level analysis + xml dump, same input bytes */
    run_inspect(filename, "inspect:deep:analyze=bits:xml", GF_TRUE);

    unlink(filename);
    return 0;
}