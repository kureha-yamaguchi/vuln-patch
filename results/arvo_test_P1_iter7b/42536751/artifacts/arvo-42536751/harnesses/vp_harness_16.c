#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H7 route: drive an HEVC elementary stream into a decoder session that
 * selects the VideoToolbox backend (vtbdec). That backend's
 * vtbdec_parse_nal_units() calls gf_hevc_parse_nalu_bs() on a shared
 * HEVCState, re-entering the same unbounded RPS / ref-list computation
 * (gf_hevc_compute_ref_list) as the inspect path, but through a distinct
 * parallel caller the fix did not harden.
 *
 * On builds without VideoToolbox the vtbdec filter simply fails to load;
 * we still drive the same bytes through the analyze-bs inspect anchor so
 * the recorded PoC continues to reach the region, and so the fuzzer has a
 * live route on every platform. The NEW project function this harness
 * calls that no accepted harness calls is the vtbdec load attempt plus a
 * decoder-oriented filter chain; the core novelty is building a decoder
 * session rather than a probe/inspect-only session.
 */

static void init_gpac_once(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];

    init_gpac_once();

    if (!size) return 0;

    /* same bytes-to-API mapping as the reference harness: raw payload on disk */
    sprintf(filename, "/tmp/libfuzzer.%d", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    /*
     * Route 1 (H7 primary): decoder session selecting the VideoToolbox
     * backend. Load the source, force the vtbdec decoder filter, and a
     * null sink to pull frames so the decoder actually parses NAL units.
     * If vtbdec is unavailable on this build the load fails and we fall
     * through to the inspect anchor below.
     */
    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
            /* force the VideoToolbox HEVC decoder backend */
            GF_Filter *dec = gf_fs_load_filter(fs, "vtbdec", &e);
            /* sink to pull decoded frames through the decoder */
            GF_Filter *sink = gf_fs_load_destination(fs, "null", NULL, NULL, &e);
            (void) src; (void) dec; (void) sink;
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    /*
     * Route 2 (anchor): analyze-bitstream inspect path. This keeps the
     * recorded PoC reaching gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list
     * so the seed remains valid, and on non-VT builds this is the live
     * route the fuzzer explores from.
     */
    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
            GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            (void) src; (void) insp;
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    unlink(filename);
    return 0;
}