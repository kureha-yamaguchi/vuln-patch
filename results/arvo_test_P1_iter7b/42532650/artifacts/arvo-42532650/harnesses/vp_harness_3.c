#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H3: rtpin_rtsp_new via SDP-driven RTSP control URL.
 *
 * Route: build an in-memory SDP blob whose a=control attribute is an
 * rtsp-like URL with an over-long scheme/prefix. Load it as a source
 * via gf_fs_load_source() so the rtp input filter configures a PID and
 * drives rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new ->
 * RTSP_UnpackURL with a caller-controlled URL whose scheme length can
 * exceed sizeof(schema)==10.
 *
 * This opens a NEW route (gf_fs_load_source / filter session / rtp input /
 * rtpin_rtsp_new) that the earlier harnesses (direct gf_rtsp_session_new /
 * RTSP_UnpackURL) did not take.
 *
 * The fuzz bytes own the a=control value: we splice (data,size) into the
 * control attribute without clamping its length, so the scheme-length
 * assumption in RTSP_UnpackURL is directly exercised.
 */

static void ensure_init(void)
{
    static int done = 0;
    if (!done) {
        /* GF_MemTrackerType: GF_MemTrackerNone is the "no tracking" mode */
        gf_sys_init(GF_MemTrackerNone, NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1) return 0;
    if (size > 4096) size = 4096;

    /* Carve the control-URL payload from the fuzz bytes. We keep them raw so
       the PoC's "rtsph://:-1.1701..." style string maps straight through. */
    char *ctrl = (char *)malloc(size + 1);
    if (!ctrl) return 0;
    memcpy(ctrl, data, size);
    ctrl[size] = 0;

    /* Strip newlines from the control value so it stays a single SDP line. */
    for (size_t i = 0; i < size; i++) {
        if (ctrl[i] == '\r' || ctrl[i] == '\n') ctrl[i] = 'a';
    }

    /* Build a minimal SDP blob. The a=control line carries the fuzzed URL,
       whose scheme can be arbitrarily long -> feeds rtpin_rtsp_new. */
    const char *sdp_hdr =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=stream\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=control:";

    size_t hdr_len = strlen(sdp_hdr);
    size_t total = hdr_len + size + 4; /* control value + CRLF + NUL */
    char *sdp = (char *)malloc(total + 1);
    if (!sdp) { free(ctrl); return 0; }

    size_t pos = 0;
    memcpy(sdp + pos, sdp_hdr, hdr_len); pos += hdr_len;
    memcpy(sdp + pos, ctrl, size);       pos += size;
    sdp[pos++] = '\r';
    sdp[pos++] = '\n';
    sdp[pos]   = 0;

    free(ctrl);

    /* Write SDP to a temp file; load it as a source through the real API so
       the rtp input filter is instantiated from the SDP and configures a PID. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); return 0; }
    fwrite(sdp, 1, strlen(sdp), fp);
    fclose(fp);
    free(sdp);

    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    /* Force SDP demux so rtpin is driven by the SDP control URL. */
    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    (void)src;

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}