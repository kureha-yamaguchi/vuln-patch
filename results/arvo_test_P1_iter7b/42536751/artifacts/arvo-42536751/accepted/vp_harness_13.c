#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H6 route: drive HEVC bytes through a media decoder filter chain so the
 * decoder-side PS-state check (mcdec_check_ps_state -> gf_hevc_parse_nalu_bs ->
 * gf_hevc_compute_ref_list) sees attacker-controlled RPS / ref-idx counts.
 *
 * We open a NEW route distinct from the reference harness:
 *   - we build an Annex-B HEVC elementary stream IN the harness (startcodes +
 *     SPS + slice NALUs) so the demuxer takes the HEVC branch;
 *   - we splice the fuzz bytes into the NALU payloads (the RPS/slice-header
 *     fields are what control the vulnerable loops);
 *   - we load a reframer + a decoder + inspect chain (gf_fs_load_destination,
 *     gf_fs_stop are project functions the accepted set does not call).
 *
 * The payload bytes come straight from (data,size) with no re-encoding, so the
 * recorded PoC remains a valid seed; we only wrap them in the Annex-B frame
 * that steers the library into the HEVC decode path.
 */

static void ensure_init(void)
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
    char filename[256];
    GF_Err e;

    ensure_init();

    if (size < 8) return 0;

    /*
     * Build an Annex-B HEVC elementary stream.
     *
     * Layout per NALU:
     *   00 00 00 01  <nal header (2 bytes)>  <payload>
     *
     * We carve the controlling fields explicitly from the fuzz bytes:
     *   - first byte selects the NAL unit type pattern mix,
     *   - the remainder is spliced as raw NALU payload so the RPS /
     *     num_ref_idx fields parsed from SPS + slice headers are fuzzer-owned.
     *
     * We emit (a) an SPS NALU (type 33) then (b) a slice NALU (TRAIL_R type 1)
     * so a prior SPS produces an RPS and the subsequent slice drives
     * gf_hevc_compute_ref_list.
     */

    /* carve a split point for the two NALU payloads */
    u32 split = (u32)(data[0]) % (u32)(size ? size : 1);
    if (split < 2) split = (size > 4) ? (u32)(size / 2) : 1;
    if (split >= size) split = (u32)(size - 1);

    const uint8_t *sps_payload = data;
    u32 sps_len = split;
    const uint8_t *slice_payload = data + split;
    u32 slice_len = (u32)(size - split);

    /* worst-case buffer: startcodes(4) + nalhdr(2) per NALU + payloads */
    size_t out_cap = size + 64;
    uint8_t *buf = (uint8_t *)malloc(out_cap);
    if (!buf) return 0;
    size_t off = 0;

    /* --- SPS NALU (nal_unit_type = 33 = GF_HEVC_NALU_SEQ_PARAM) --- */
    buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x01;
    /* HEVC 2-byte NAL header: forbidden_zero(1)=0, type(6), layer_id(6), tid+1(3) */
    buf[off++] = (uint8_t)(33 << 1);   /* type=33, layer_id upper bits = 0 */
    buf[off++] = 0x01;                 /* layer_id low=0, temporal_id_plus1=1 */
    if (sps_len > 0) {
        memcpy(buf + off, sps_payload, sps_len);
        off += sps_len;
    }

    /* --- Slice NALU (nal_unit_type = 1 = GF_HEVC_NALU_SLICE_TRAIL_R) --- */
    buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x01;
    buf[off++] = (uint8_t)(1 << 1);    /* type=1 slice */
    buf[off++] = 0x01;                 /* temporal_id_plus1=1 */
    if (slice_len > 0) {
        memcpy(buf + off, slice_payload, slice_len);
        off += slice_len;
    }

    /* Write to a temp file with a .hvc extension so the demuxer recognises
     * the HEVC Annex-B dialect and loads the reframer + decoder chain. */
    sprintf(filename, "/tmp/libfuzzer.%d.hvc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(buf); return 0; }
    fwrite(buf, 1, off, fp);
    fclose(fp);
    free(buf);

    /* Build the session: source -> (reframe) -> decoder -> inspect.
     * Loading a decoder destination forces the media-decoder PS-state check
     * path (H6) rather than the inspect-only analyze path of the PoC. */
    GF_FilterSession *fs = gf_fs_new(0, GF_FS_SCHEDULER_DIRECT, GF_FS_FLAG_NO_REGULATION, NULL);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (src) {
        /* Force a decode path: ask for a raw-video sink via inspect so a
         * decoder filter is inserted between reframer and sink. This routes
         * the HEVC NALUs through the decoder's PS-state check. */
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        /* Also try a decoder-forcing destination (reframer+decoder chain). */
        gf_fs_load_destination(fs, "null", "reframer", NULL, &e);

        gf_fs_run(fs);
        gf_fs_stop(fs);
    }

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}