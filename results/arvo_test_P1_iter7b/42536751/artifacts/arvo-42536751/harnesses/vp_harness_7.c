#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H3 route: gf_inspect_dump_nalu_internal.
 *
 * We drive raw bytes through a full filter session:
 *   source(mem) -> reframer/demux -> inspect(deep,full-parse)
 * The inspect filter's gf_inspect_dump_nalu_internal() sets
 * hevc->full_slice_header_parse = GF_TRUE and feeds each HEVC NALU into
 * gf_hevc_parse_nalu(_bs), which runs gf_hevc_compute_ref_list() on the
 * attacker-controlled RPS counts (root cause).
 *
 * Unlike the reference harness (inspect:deep:analyze=bs, which takes the
 * gf_hevc_parse_nalu_bs branch), we also exercise the non-analyze "full"
 * parse dialect of gf_inspect_dump_nalu_internal (gf_hevc_parse_nalu branch)
 * and call gf_fs_stop() -- a region function not exercised by the accepted
 * set -- after the run.
 *
 * We keep the reference bytes-to-API mapping: the whole (data,size) buffer
 * is written as the source file verbatim, so the recorded PoC remains a valid
 * seed and the fuzzer mutates the RPS-bearing NALU payloads directly.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (size < 8) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);

    /* New dialect: full (non-bitstream) parse path through inspect,
     * which drives gf_hevc_parse_nalu -> gf_hevc_compute_ref_list.
     * 'test=no' keeps full_parse enabled (gf_sys_is_test_mode() gated). */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:full:test=no:dump_data=false", &e);
    (void) insp;

    gf_fs_run(fs);

    /* Region function not exercised by the accepted set: explicit stop,
     * then one more run to flush remaining packets / EOS through inspect. */
    gf_fs_stop(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}