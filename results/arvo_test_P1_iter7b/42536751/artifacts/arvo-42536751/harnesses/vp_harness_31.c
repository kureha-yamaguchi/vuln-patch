#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (size) fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /*
     * H2 route: non-analyze full-parse inspect path.
     *
     * The reference harness loads "inspect:deep:analyze=bs", which forces
     * full_bs_dump == INSPECT_ANALYZE_BS and drives gf_hevc_parse_nalu_bs.
     *
     * Here we load the inspect filter with deep+full but WITHOUT analyze=bs.
     * In gf_inspect_dump_nalu_internal this makes full_bs_dump<INSPECT_ANALYZE_BS,
     * and because the fuzzer build is not in gf_sys_is_test_mode() the code takes
     *     full_parse = GF_TRUE;  full_bs_dump = 0;
     * then the "else" branch runs:
     *     hevc->full_slice_header_parse = GF_TRUE;
     *     res = gf_hevc_parse_nalu(ptr, ptr_size, hevc, ...);
     * which internally reaches gf_hevc_compute_ref_list with the same
     * unbounded RPS / ref-idx counts as the recorded crash -- a distinct
     * entry point (gf_hevc_parse_nalu) from the PoC's gf_hevc_parse_nalu_bs.
     *
     * The PoC bytes are fed to the API EXACTLY as the reference harness feeds
     * them (same file, same source loader), so the recorded seed still drives
     * the HEVC parse state the same way.
     */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /* non-analyze full-parse path (H2): deep + full, NO analyze=bs */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:fmt=none", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}