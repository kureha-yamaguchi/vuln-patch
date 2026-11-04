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

    if (size == 0) return 0;

    /* Initialize library bits once. Ensure we are NOT in test mode, so that
       gf_inspect_dump_nalu_internal takes the full_parse branch:
         if (!gf_sys_is_test_mode() && full_bs_dump) full_parse = GF_TRUE;
       This drives gf_hevc_parse_nalu (H2) rather than gf_hevc_parse_nalu_bs. */
    if (!g_init) {
        g_init = 1;
        /* no gf_sys_init call available in the reference harness; the filter
           session new/defaults handles library init implicitly. Keep logging
           identical in spirit to the reference harness. */
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    }

    /* Keep the reference harness byte-to-API mapping EXACTLY:
       write the raw fuzz bytes to a temp file and let the source filter
       probe/demux them, then feed packets to the inspect filter. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /* H2 route: inspect with deep dump (full packet dump -> inspect_dump_packet
       -> gf_inspect_dump_nalu_internal) but WITHOUT analyze=bs. That makes
       full_bs_dump < INSPECT_ANALYZE_BS while still being truthy, so the
       non-analyze full_parse branch calls gf_hevc_parse_nalu() which runs the
       same unbounded gf_hevc_compute_ref_list logic on attacker-controlled
       RPS / ref-idx counts. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:fmt=%data%", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}