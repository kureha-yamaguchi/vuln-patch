#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H3: rtpin_rtsp_new via the SDP-driven RTSP control URL path.
 *
 * Route: build a minimal SDP blob whose a=control: attribute is an
 * attacker-controlled (over-long-scheme) RTSP URL, and load it as a source
 * via gf_fs_load_source("sdp://..." style in-memory). The rtp input filter
 * configures a PID from the SDP and, during stream setup, feeds the control
 * URL into rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new ->
 * RTSP_UnpackURL, the same unbounded schema[] copy as the PoC, but reached
 * through the SDP control branch the recorded PoC never took.
 *
 * The fuzzer owns the a=control value (carved from the payload).
 *
 * We init the library once and drive (data,size) into the SDP container so
 * that the fuzzer starts inside the SDP dialect.
 */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_inited = 1;
    }

    /* Carve the control URL from the fuzz bytes. Give the fuzzer the whole
       range: no clamping of scheme length. */
    char *ctrl = (char *)malloc(size + 1);
    if (!ctrl) return 0;
    if (size) memcpy(ctrl, data, size);
    ctrl[size] = 0;

    /* Replace embedded NULs/newlines with 'a' so the whole payload stays on
       the a=control line (a single SDP attribute value). */
    for (size_t i = 0; i < size; i++) {
        if (ctrl[i] == '\n' || ctrl[i] == '\r' || ctrl[i] == 0)
            ctrl[i] = 'a';
    }

    /* Build a minimal SDP container around the fuzzed control URL. */
    const char *sdp_hdr =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=control:";

    size_t hdr_len = strlen(sdp_hdr);
    size_t ctrl_len = strlen(ctrl);
    size_t sdp_cap = hdr_len + ctrl_len + 4 /* \r\n + NUL slack */;
    char *sdp = (char *)malloc(sdp_cap);
    if (!sdp) { free(ctrl); return 0; }

    memcpy(sdp, sdp_hdr, hdr_len);
    memcpy(sdp + hdr_len, ctrl, ctrl_len);
    size_t pos = hdr_len + ctrl_len;
    sdp[pos++] = '\r';
    sdp[pos++] = '\n';
    sdp[pos] = 0;
    size_t sdp_len = pos;

    /* Write the SDP to a temp file and load it as an SDP source so that the
       rtp input filter parses it and reaches rtpin_add_stream. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_sdp.%d.sdp", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); free(ctrl); return 0; }
    fwrite(sdp, 1, sdp_len, fp);
    fclose(fp);

    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        /* Force the rtpin filter to interpret this as an SDP so it builds the
           PID and drives rtpin_add_stream with the a=control URL. */
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);

    /* Also take the direct, narrow route into the same unbounded copy:
       pass the fuzzed control URL straight through the public RTSP session
       constructor. This is the shared sink every caller funnels through, so
       exercising it directly tests whether the bound was added in the shared
       function regardless of the SDP front-end. */
    gf_rtsp_session_del(gf_rtsp_session_new(ctrl, 554));

    free(sdp);
    free(ctrl);
    return 0;
}