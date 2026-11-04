#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2 route: HEVC non-analyze full-parse inspect path.
 *
 * The reference harness loads "inspect:deep:analyze=bs", which drives the
 * INSPECT_ANALYZE_BS branch of gf_inspect_dump_nalu_internal (calls
 * gf_hevc_parse_nalu_bs). This harness instead drives the sibling branch:
 * full_bs_dump < INSPECT_ANALYZE_BS with full dump enabled, so the code takes
 *      if (!gf_sys_is_test_mode() && full_bs_dump) full_parse = GF_TRUE;
 * and later
 *      if (full_parse) hevc->full_slice_header_parse = GF_TRUE;
 *      res = gf_hevc_parse_nalu(ptr, ptr_size, hevc, ...);
 * gf_hevc_parse_nalu internally runs the same gf_hevc_compute_ref_list logic
 * with the same unbounded RPS/ref-idx indexing -- a distinct parse entry
 * point (H2) that the inspect-bitstream fix did not necessarily harden.
 *
 * To take this branch we must NOT pass analyze=bs (that forces the BS path),
 * but we DO need full dump (deep + full) so full_parse becomes TRUE. We also
 * must not be in test mode for full_parse to be set; this harness does not
 * enable test mode.
 *
 * Byte-to-API mapping is kept identical to the reference harness: the raw
 * (data,size) bytes are written to a file and fed to the filter session as
 * the source, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    /* initialise the library once */
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (size) fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /*
     * H2 route: "inspect:deep:full" enables deep inspection and full packet
     * dump WITHOUT analyze=bs, so gf_inspect_dump_nalu_internal takes the
     * full_parse branch calling gf_hevc_parse_nalu (not gf_hevc_parse_nalu_bs).
     * This reaches gf_hevc_compute_ref_list along a different call path than
     * the recorded PoC's analyze-bs route.
     */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:fmt=%data%", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}