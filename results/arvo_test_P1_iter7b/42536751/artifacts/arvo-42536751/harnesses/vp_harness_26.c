#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H2: gf_hevc_parse_nalu (HEVC non-analyze full-parse inspect path).
 *
 * The reference harness loads "inspect:deep:analyze=bs", which forces the
 * INSPECT_ANALYZE_BS branch in gf_inspect_dump_nalu_internal and reaches the
 * vulnerable ref-list computation via gf_hevc_parse_nalu_bs.
 *
 * Here we deliberately take the OTHER branch: full_bs_dump < INSPECT_ANALYZE_BS
 * combined with !gf_sys_is_test_mode(), so full_parse==GF_TRUE and the dump
 * goes through gf_hevc_parse_nalu(ptr, ptr_size, ...) instead. That internal
 * call sets hevc->full_slice_header_parse and runs the exact same unbounded
 * gf_hevc_compute_ref_list over attacker-controlled RPS / ref-idx counts.
 *
 * We keep the PoC's bytes-to-API mapping intact: raw (data,size) is written to
 * the in-file and handed to gf_fs_load_source unchanged, so the recorded PoC
 * remains a valid seed. We only diverge in which inspect option path is driven,
 * opening a new route into the region (no analyze=bs this time).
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

    if (!size) return 0;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h2.%d", (int) getpid());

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

    e = GF_OK;
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /*
     * Deep + full dump but NO analyze=bs: this selects the full_parse branch
     * (gf_hevc_parse_nalu) rather than the analyze-bs branch
     * (gf_hevc_parse_nalu_bs). Route the output to a file so 'deep'/'full'
     * packet dumping actually runs. 'test' is left unset so that
     * gf_sys_is_test_mode() is false and full_parse is taken.
     */
    GF_Filter *insp = gf_fs_load_filter(fs,
        "inspect:deep:full:fmt=all:log=/dev/null", &e);
    (void) insp;

    gf_fs_run(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}