#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Route: file source -> (auto-loaded HEVC reframer) -> inspect(deep, analyze=bs|bits)
 * inspect_process -> inspect_dump_packet -> gf_inspect_dump_nalu_internal
 *   -> gf_hevc_parse_nalu_bs (full_slice_header_parse) -> gf_hevc_compute_ref_list
 *
 * The input bytes are written to a file unchanged, exactly as in the reference
 * harness, so the recorded PoC remains a valid seed. On top of the anchor run
 * (analyze=bs), a second session re-parses the same file with the bit-level
 * analyzer and XML output. This drives the same HEVC state machine, including
 * the SPS short-term RPS parsing and the slice ref-list computation, along a
 * different logging and dump path.
 */

static void run_session(const char *filename, const char *inspect_args)
{
    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (!src) {
        gf_fs_del(fs);
        return;
    }
    GF_Filter *insp = gf_fs_load_filter(fs, inspect_args, &e);
    (void)insp;
    gf_fs_run(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    if (!data || !size) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Anchor: same mapping and options as the reference target. */
    run_session(filename, "inspect:deep:analyze=bs");

    /* Explore: bit-level analysis with XML dump. This reaches
       gf_hevc_parse_nalu_bs with full slice header parsing again, starting
       from a fresh HEVC state. */
    run_session(filename, "inspect:deep:analyze=bits:xml");

    unlink(filename);
    return 0;
}