#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H2: gf_hevc_parse_nalu (HEVC non-analyze full-parse inspect path).
 *
 * Root cause under test: gf_hevc_compute_ref_list trusts RPS counts and
 * active-ref-index counts from SPS/slice header without bounding them against
 * the fixed-size stack arrays. The analyze=bs path (reference harness) reaches
 * it via gf_hevc_parse_nalu_bs; THIS harness drives the *other* inspect branch:
 * full dump enabled but NOT analyze=bs, and NOT test mode. In that branch
 * gf_inspect_dump_nalu_internal sets hevc->full_slice_header_parse=GF_TRUE and
 * calls gf_hevc_parse_nalu(ptr,ptr_size,...), which internally runs the same
 * unbounded compute-ref-list logic.
 *
 * The condition to take the full_parse branch is:
 *      full_bs_dump < INSPECT_ANALYZE_BS   &&  !gf_sys_is_test_mode()  &&  full_bs_dump
 * which the "inspect:deep" filter (without analyze=bs) satisfies (deep => full
 * dump mode non-analyze).
 *
 * We feed the fuzz bytes verbatim as the source file (same bytes->API mapping
 * as the reference harness), so the recorded PoC remains a valid seed; the
 * fuzzer's mutations of the RPS / ref-idx fields in the embedded HEVC bitstream
 * drive THIS site with attacker-controlled counts.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_init) {
        /* library is initialised implicitly by gf_fs_new_defaults, but keep a
           guard flag to make the one-time nature explicit */
        g_init = 1;
    }

    if (!size) return 0;

    sprintf(filename, "/tmp/libfuzzer_h2.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /*
     * Diverge from the reference harness: load inspect in "deep + full" mode
     * WITHOUT analyze=bs. This selects full_bs_dump < INSPECT_ANALYZE_BS with
     * full dump enabled, so gf_inspect_dump_nalu_internal takes the full_parse
     * branch and calls gf_hevc_parse_nalu() -> gf_hevc_compute_ref_list().
     *
     * "fmt" forces a packet dump (full) path. Combining deep + fmt keeps us on
     * the non-analyze NALU parse branch while still reaching the HEVC parser.
     */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:allp", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}