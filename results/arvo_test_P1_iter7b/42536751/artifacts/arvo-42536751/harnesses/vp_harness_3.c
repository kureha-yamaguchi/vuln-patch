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
 * Reference harness drives "inspect:deep:analyze=bs" which takes the
 * INSPECT_ANALYZE_BS branch (gf_hevc_parse_nalu_bs). The sibling route we
 * want is full_bs_dump < INSPECT_ANALYZE_BS && !gf_sys_is_test_mode(), i.e.
 * the "full dump" branch that sets full_parse=GF_TRUE and calls
 * gf_hevc_parse_nalu(), which internally runs gf_hevc_compute_ref_list with
 * the same unbounded RPS/ref-idx indexing.
 *
 * That branch is taken by "inspect:deep" (deep enables full dump) WITHOUT
 * analyze=bs, provided we are not in test mode. We keep the reference
 * harness's exact byte-to-API mapping (raw bytes written to a file, fed to
 * gf_fs_load_source) so the recorded PoC remains a valid seed; we only change
 * the inspect filter options to steer into the sibling parse entry point.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!size) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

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
    (void)src;

    /*
     * "deep" => full dump (ctx->full), triggering gf_inspect_dump_nalu_internal
     * with full_bs_dump != 0 but < INSPECT_ANALYZE_BS (no analyze=bs). When
     * gf_sys_is_test_mode() is false, this sets full_parse=GF_TRUE and routes
     * HEVC NALUs through gf_hevc_parse_nalu() -> gf_hevc_compute_ref_list,
     * the H2 sibling entry point. "fmt" forces packet dump without the xml/bs
     * path. "deep" alone with a format drives inspect_dump_packet().
     */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:fmt=%data%", &e);
    (void)insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}