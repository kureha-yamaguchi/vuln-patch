#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2: gf_hevc_parse_nalu (HEVC non-analyze full-parse inspect path).
 *
 * The reference harness loads "inspect:deep:analyze=bs", which takes the
 * INSPECT_ANALYZE_BS branch in gf_inspect_dump_nalu_internal() and parses via
 * gf_hevc_parse_nalu_bs().  H2 wants the OTHER branch: full_bs_dump but NOT
 * INSPECT_ANALYZE_BS, and !gf_sys_is_test_mode(), so full_parse=GF_TRUE and the
 * code calls gf_hevc_parse_nalu() instead -- which internally runs the same
 * gf_hevc_compute_ref_list() with unbounded RPS counts.
 *
 * To force that branch we load "inspect:deep" (deep dump, no analyze=bs).  We
 * also must make sure test-mode is off so full_parse is taken; the library's
 * gf_sys_is_test_mode() returns GF_FALSE unless the session was created with the
 * test flag, which gf_fs_new_defaults(0) does not set.
 *
 * Byte-to-API mapping is kept identical to the reference harness: the fuzz bytes
 * are written verbatim to a temp file and handed to gf_fs_load_source(), so the
 * recorded PoC stays a valid seed.  We diverge only in the inspect filter args
 * (different mode = new route into the touched region).
 */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_inited = 1;
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* New route: inspect in deep (full) dump mode WITHOUT analyze=bs, which
     * drives gf_inspect_dump_nalu_internal() down the full_parse / gf_hevc_parse_nalu
     * path instead of the analyze-bs / gf_hevc_parse_nalu_bs path exercised by the
     * reference harness. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /* deep enables full packet dump; no analyze=bs keeps full_bs_dump < INSPECT_ANALYZE_BS,
     * so full_parse becomes GF_TRUE and gf_hevc_parse_nalu() is used. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:fmt=none:interleave=false", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}