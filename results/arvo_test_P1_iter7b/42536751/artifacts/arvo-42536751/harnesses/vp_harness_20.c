#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H7 route: drive an HEVC elementary stream through a decoding filter chain,
 * so that a decoder backend (VideoToolbox / mediacodec / internal HEVC decoder,
 * whichever the build selects) calls gf_hevc_parse_nalu_bs with a shared
 * HEVCState and re-enters the unbounded RPS/ref-list computation in
 * gf_hevc_compute_ref_list.
 *
 * We stay entirely on the public GF_FilterSession API (no private HEVCState
 * types), build an HEVC-shaped Annex-B stream in memory, and splice the fuzz
 * bytes into the NALU payload fields that feed the RPS counts.
 *
 * To avoid the unrelated half-initialised-filter teardown UAF, we only drive a
 * forced-HEVC source into an inspect analyze-bs sink (a stable, fully-set-up
 * chain), and keep per-input work small.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];
    GF_FilterSession *fs;
    GF_Filter *src, *insp;

    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }

    /* need at least a tiny stream to be worth parsing */
    if (size < 8) return 0;
    /* keep per-input work bounded */
    if (size > (1u << 20)) size = (1u << 20);

    /*
     * Build an HEVC Annex-B container in memory and splice the fuzz bytes into
     * the NALU payloads. We emit:
     *   - an HEVC VPS/SPS/PPS prefix region derived from the fuzz bytes (the
     *     SPS carries the RPS num_negative_pics / num_positive_pics fields the
     *     root cause depends on), and
     *   - a slice NALU carved from the remaining fuzz bytes (slice_type,
     *     num_ref_idx_l0/l1_active).
     *
     * We do NOT re-encode: we prepend fixed Annex-B start codes + NAL headers
     * so the demux takes the HEVC branch, then let the fuzzer own every payload
     * byte. This keeps the recorded PoC a valid seed (its bytes flow straight
     * into the payload region) while letting mutation drive the RPS fields.
     */

    /* Worst case: a few start codes + headers + all of data. */
    size_t cap = size + 64;
    uint8_t *buf = (uint8_t *) malloc(cap);
    if (!buf) return 0;

    size_t off = 0;
    const uint8_t *p = data;
    size_t rem = size;

    /* Emit one Annex-B NALU: start code 00 00 00 01, 2-byte NAL header with the
     * given nal_unit_type, then payload bytes carved from the fuzz stream. */
    #define EMIT_NAL(nut, payload, plen) do {                          \
        if (off + 6 + (plen) > cap) break;                             \
        buf[off++] = 0x00; buf[off++] = 0x00;                          \
        buf[off++] = 0x00; buf[off++] = 0x01;                          \
        /* HEVC NAL header: forbidden_zero(1)=0, type(6), layer(6), tid(3) */ \
        buf[off++] = (uint8_t)(((nut) & 0x3f) << 1);                   \
        buf[off++] = 0x01; /* layer_id=0, temporal_id_plus1=1 */       \
        if (payload && (plen)) { memcpy(buf + off, (payload), (plen)); off += (plen); } \
    } while (0)

    /* Carve how much of the fuzz stream goes to the SPS vs the slice. The first
     * byte decides the split so the fuzzer can move bytes between the SPS RPS
     * region and the slice-header region. */
    uint8_t split = p[0];
    p++; rem--;

    size_t sps_len = (rem * (size_t)(split + 1)) / 256;
    if (sps_len > rem) sps_len = rem;
    size_t slice_len = rem - sps_len;

    const uint8_t *sps_payload = p;
    const uint8_t *slice_payload = p + sps_len;

    /* GF_HEVC_NALU_VID_PARAM=32, SEQ_PARAM=33, PIC_PARAM=34 */
    /* Emit VPS (small, derived from head of sps region), SPS (carries RPS),
     * PPS, then a slice (carries slice_type / num_ref_idx). */
    EMIT_NAL(32 /*VPS*/, sps_payload, sps_len > 4 ? 4 : sps_len);
    EMIT_NAL(33 /*SPS*/, sps_payload, sps_len);
    EMIT_NAL(34 /*PPS*/, slice_payload, slice_len > 4 ? 4 : slice_len);
    /* GF_HEVC_NALU_SLICE_TRAIL_R = 1 : a slice that reaches ref-list compute */
    EMIT_NAL(1 /*slice*/, slice_payload, slice_len);

    #undef EMIT_NAL

    if (off < 12) { free(buf); return 0; }

    /* Write the synthesised HEVC Annex-B stream to a temp file and let the
     * demux + decoder chain pick it up. Forcing the .hvc extension makes the
     * naludmx reframer take the HEVC branch, which feeds decoders (VideoToolbox
     * on VT builds, internal/mediacodec elsewhere) -> gf_hevc_parse_nalu_bs. */
    sprintf(filename, "/tmp/libfuzzer.%d.hvc", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(buf); return 0; }
    fwrite(buf, 1, off, fp);
    fclose(fp);
    free(buf);

    fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    e = GF_OK;
    src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (!src || (e != GF_OK)) {
        gf_fs_del(fs);
        unlink(filename);
        return 0;
    }

    /* inspect in analyze-bs mode forces full_slice_header_parse, driving the
     * decoded/parsed NALUs through the ref-list computation. This is the stable,
     * fully-set-up sink (avoids the failed-filter-setup teardown UAF path). */
    e = GF_OK;
    insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs:log=null", &e);
    (void) insp;

    gf_fs_run(fs);
    gf_fs_del(fs);
    unlink(filename);

    return 0;
}