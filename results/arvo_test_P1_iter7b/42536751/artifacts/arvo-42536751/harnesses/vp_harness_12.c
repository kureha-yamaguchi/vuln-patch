#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H5 route: drive the fuzzed bytes through the CENC decrypt path so that
 * HEVC NALU parsing (and thus gf_hevc_compute_ref_list) is reached from
 * cenc_get_clear_bytes / the crypto filter chain rather than the inspect
 * analyze-bs path walked by the reference harness.
 *
 * We keep the reference harness's byte-to-API mapping for the PoC EXACTLY:
 * write (data,size) verbatim to a temp file and load it as the source. We
 * then diverge by inserting the CENC decrypt filter (cdcrypt) ahead of the
 * inspector, so the same bytes are routed through a new region entry point
 * (gf_fs_load_filter "cdcrypt"), which no accepted harness calls.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    if (size < 4) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    /* Load the fuzzed file as source - same byte-to-API mapping as reference. */
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void) src;

    /*
     * NEW ROUTE: insert the CENC decrypt filter. When the input demuxes to a
     * CENC-protected HEVC track, cdcrypt drives cenc_get_clear_bytes which
     * calls gf_hevc_parse_nalu_bs on attacker-controlled NALU payloads,
     * re-entering the unbounded RPS/ref-list computation from a different
     * caller than the inspect path. This is the H5 sibling site.
     *
     * If the source isn't CENC, the filter chain simply won't link this stage,
     * but the inspector below still exercises the data so the PoC seed remains
     * live and the session still runs.
     */
    GF_Filter *dec = gf_fs_load_filter(fs, "cdcrypt", &e);
    (void) dec;

    /* Terminal inspector so every linked chain is driven to EOS; use the
     * full-header-parse analyze mode so HEVC slice headers are fully parsed
     * wherever the data lands. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=on", &e);
    (void) insp;

    gf_fs_run(fs);

    gf_fs_del(fs);

    unlink(filename);
    return 0;
}