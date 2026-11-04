#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* H2 route: drive the inspect filter in full-dump (deep) mode WITHOUT analyze=bs.
 * In gf_inspect_dump_nalu_internal, full_bs_dump < INSPECT_ANALYZE_BS and
 * !gf_sys_is_test_mode() takes the full_parse branch, which sets
 * hevc->full_slice_header_parse = GF_TRUE and calls gf_hevc_parse_nalu(),
 * internally running gf_hevc_compute_ref_list() on attacker-controlled RPS.
 *
 * Anchor: keep the reference harness's byte-to-API mapping exactly (bytes
 * written to a temp file, fed to gf_fs_load_source + inspect filter).
 * Explore: use "inspect:deep" (full dump, full_parse path) instead of
 * "inspect:deep:analyze=bs" (bitstream path) so the alternate parse entry
 * gf_hevc_parse_nalu is exercised rather than gf_hevc_parse_nalu_bs.
 */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_inited) {
        g_inited = 1;
        /* library init is handled by gf_fs_new_defaults internally in this
         * project's fuzz build; nothing extra needed here */
    }

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (size) fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* H2 variant: full dump (deep) WITHOUT analyze=bs -> full_parse branch,
     * which calls gf_hevc_parse_nalu() (non-bitstream sibling entry) with
     * full_slice_header_parse enabled. Carve a single option byte from the
     * head of the fuzz input to let the fuzzer also explore the analyze path,
     * but default to the new (deep-only) route first. */
    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
            GF_Filter *insp;
            const char *mode;

            /* select which inspect mode to drive: alternate between the H2
             * full-parse (deep) route and the analyze=bs route so both parse
             * entry points are exercised across mutations */
            if (size && (data[0] & 0x01))
                mode = "inspect:deep:analyze=bs";
            else
                mode = "inspect:deep:fmt=%data%"; /* deep full dump, no analyze */

            insp = gf_fs_load_filter(fs, mode, &e);
            (void) src;
            (void) insp;

            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    unlink(filename);
    return 0;
}