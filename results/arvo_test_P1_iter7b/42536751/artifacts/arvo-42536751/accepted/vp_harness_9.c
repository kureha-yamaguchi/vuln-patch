#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H4: naludmx_parse_nal_hevc route.
 *
 * Root cause: gf_hevc_compute_ref_list (reached via gf_hevc_parse_nalu_bs)
 * trusts rps->num_negative_pics/num_positive_pics and num_ref_idx_l*_active
 * without bounding them against its fixed stack arrays.
 *
 * The recorded PoC reaches that helper via the inspect NALU-dump path.
 * This harness takes a DIFFERENT route into the same vulnerable helper:
 * it forces the raw-HEVC Annex-B demuxer (reframe_nalu / naludmx) to parse
 * the stream. naludmx_parse_nal_hevc() is a parallel caller of
 * gf_hevc_parse_nalu_bs outside the inspect neighbourhood, so it drives the
 * same unbounded RPS/ref-list computation along an unhardened path.
 *
 * We:
 *   - hint the source extension to "hvc" so the raw HEVC reframer is picked
 *     (the fuzzer starts inside the Annex-B dialect, not the MPD/ISOBMFF one
 *      the PoC's first bytes suggest);
 *   - prepend a leading Annex-B 4-byte start code so the demuxer locks on
 *     from byte 0 even if the mutated payload lost its own;
 *   - splice the fuzz bytes verbatim as the elementary stream payload
 *     (same bytes-to-API mapping as the reference harness: no re-encoding,
 *      no length prefix) so the recorded PoC remains a valid seed and the
 *      RPS counts stay fully fuzzer-controlled.
 *   - drive the demuxer into a reframer -> inspect chain and run the session,
 *     so on a fixed build the whole route executes and keeps exploring.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];

    if (!g_init) {
        /* keep library init cheap and quiet, once */
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }

    if (size < 2) return 0;

    /*
     * Build the Annex-B container in the harness:
     * emit a fixed 4-byte start code so reframe_nalu takes the HEVC branch,
     * then splice the fuzz bytes unchanged as the elementary stream.
     * The fuzzer owns the NAL header, SPS RPS counts and slice ref-idx that
     * follow.
     */
    static const uint8_t startcode[4] = { 0x00, 0x00, 0x00, 0x01 };
    size_t total = sizeof(startcode) + size;
    uint8_t *buf = (uint8_t *) malloc(total);
    if (!buf) return 0;
    memcpy(buf, startcode, sizeof(startcode));
    memcpy(buf + sizeof(startcode), data, size);

    sprintf(filename, "/tmp/libfuzzer_h4.%d.hvc", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(buf); return 0; }
    fwrite(buf, 1, total, fp);
    fclose(fp);
    free(buf);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    /*
     * Force the raw-HEVC demuxer route via explicit extension hint "hvc",
     * so gf_fs_load_source selects reframe_nalu (naludmx) rather than letting
     * the probe choose an ISOBMFF/MPD front-end as the PoC's magic suggests.
     */
    GF_Filter *src = gf_fs_load_source(fs, filename, "ext=hvc", NULL, &e);
    if (!src) {
        /* fall back to unhinted probing to still open a route on odd inputs */
        src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    }

    if (src) {
        /*
         * Reframer -> inspect(deep, analyze=bs, full) chain.
         * analyze=bs makes inspect set full_slice_header_parse and route NALUs
         * through gf_hevc_parse_nalu_bs; combined with the raw-HEVC demuxer the
         * slices arrive from naludmx_parse_nal_hevc's framing, a route distinct
         * from the recorded PoC's MPD/ISOBMFF front-end.
         */
        GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs:full", &e);
        (void) insp;
        gf_fs_run(fs);
    }

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}