#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int g_inited = 0;

/* Run the given bytes through a filter session:
   source file -> inspect filter (with the given options) -> run.
   This keeps the reference harness's exact byte-to-API mapping for the
   PoC (raw bytes written to a temp file, probed/loaded by gf_fs_load_source),
   while allowing us to vary the inspect filter configuration to open a new
   route into gf_inspect_dump_nalu_internal / gf_hevc_parse_nalu[_bs]. */
static void run_inspect(const uint8_t *data, size_t size, const char *insp_args)
{
    char filename[256];
    GF_Err e;

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return;
    if (size) fwrite(data, size, 1, fp);
    fclose(fp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;
    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        g_inited = 1;
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
    }

    if (!data) return 0;

    /* Anchor: exact reference-harness mapping — same bytes, same analyze=bs
       mode, which drives gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs
       -> gf_hevc_compute_ref_list (the recorded crash route). */
    run_inspect(data, size, "inspect:deep:analyze=bs");

    /* New route: the non-bitstream full-parse inspect path. This takes the
       `full_parse` branch inside gf_inspect_dump_nalu_internal, which calls
       gf_hevc_parse_nalu (byte-buffer entry) instead of gf_hevc_parse_nalu_bs,
       yet still sets full_slice_header_parse and runs the same unbounded
       ref-list computation. No accepted harness exercises this configuration. */
    run_inspect(data, size, "inspect:deep:analyze=on");

    return 0;
}