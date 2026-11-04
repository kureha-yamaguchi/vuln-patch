#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* ANCHOR: same byte-to-API mapping as the reference harness.
       The whole file is handed to the source filter unchanged, and the
       inspect filter is driven in deep+analyze=bs mode which routes the
       parsed NAL units into gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /* EXPLORE: use a different inspect option set than the reference harness.
       The reference uses "inspect:deep:analyze=bs"; here we add dump_data and
       crc which drive additional inspect code paths (gf_crc_32, data dump)
       while still exercising the analyze=bs NAL parsing path that reaches
       gf_hevc_parse_nalu_bs / gf_hevc_compute_ref_list. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs:fmt:crc:dump_data", &e);
    (void) insp;

    gf_fs_run(fs);

    /* EXPLORE: sibling public entry point not used by the reference harness.
       gf_fs_stop also drives gf_fs_thread_proc (a crash-frame function) and
       flushes remaining tasks, giving the fuzzer a second route through the
       session scheduler after the run has completed. */
    gf_fs_stop(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}