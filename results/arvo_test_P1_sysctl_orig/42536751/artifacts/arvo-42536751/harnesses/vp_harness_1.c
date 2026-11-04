#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Root-cause probe for the heap-buffer-overflow in gf_hevc_compute_ref_list.
 *
 * Route: gf_fs_run -> inspect_process -> inspect_dump_packet
 *        -> gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs
 *        -> gf_hevc_compute_ref_list
 *
 * Bytes-to-API mapping is the same as the reference harness. The fuzz input
 * is written verbatim to a temp file and loaded as a source, so the recorded
 * PoC stays a valid seed.
 *
 * Pass 1 always uses the reference configuration (deep, analyze=bs).
 * Pass 2 re-runs the same file with a different inspect analysis mode,
 * chosen from the input. This exercises:
 *  - bit-level logging (bits),
 *  - the non-bitstream route (gf_hevc_parse_nalu, with full_slice_header_parse
 *    when not in test mode),
 *  - XML output.
 * All of these reach the same slice-header / RPS ref-list computation.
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
    static const char *variants[] = {
        "inspect:deep:analyze=bits",
        "inspect:deep:analyze=on",
        "inspect:deep:xml:analyze=bs",
        "inspect:deep:xml:analyze=bits",
        "inspect:deep:analyze=bs:interleave=0",
    };

    if (!data || !size) return 0;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Pass 1: reference route, direct path into gf_hevc_compute_ref_list */
    run_session(filename, "inspect:deep:analyze=bs");

    /* Pass 2: same parsed input, different analysis mode */
    {
        uint32_t h = 0;
        size_t i;
        size_t lim = size < 64 ? size : 64;
        for (i = 0; i < lim; i++) h = h * 31 + data[size - 1 - i];
        h ^= (uint32_t)size;
        run_session(filename, variants[h % (sizeof(variants) / sizeof(variants[0]))]);
    }

    unlink(filename);
    return 0;
}