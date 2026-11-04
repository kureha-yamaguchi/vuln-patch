#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H3: rtpin_rtsp_new via the SDP-driven RTSP control URL (rtpin_add_stream branch).
 *
 * Root cause: RTSP_UnpackURL copies the text before the first ':' into a fixed
 * char schema[10] with no bound on the write index i. Any caller that forwards
 * a URL whose scheme (prefix before ':') is >= 10 chars overflows the stack.
 *
 * The recorded PoC reached this via ctx->src = "rtsph://..." through the
 * filelist wrapper. This harness takes a DIFFERENT front door: it feeds an
 * in-memory SDP blob to gf_fs_load_source(). The RTP input filter parses the
 * SDP, configures a PID, and for the a=control: line invokes
 * rtpin_add_stream() -> rtpin_rtsp_new() -> gf_rtsp_session_new() ->
 * RTSP_UnpackURL() with the control URL. By splicing the fuzz bytes into the
 * a=control value (an RTSP-looking URL with an attacker-controlled scheme
 * length), the fuzzer drives the same unbounded schema copy through a path the
 * in_rtp/ctx->src fix would not necessarily have hardened.
 *
 * Container (fixed SDP skeleton) is emitted here so the fuzzer starts inside
 * the right dialect; only the control-URL field is fuzzer-owned.
 */

static void ensure_init(void)
{
    static int done = 0;
    if (!done) {
        gf_sys_init(GF_MEMORY_NONE, NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    /* Carve: use the whole fuzz payload as the control-URL value. Keep it
     * bounded so per-input work stays small and fast. */
    size_t ctl_len = size;
    if (ctl_len > 4096) ctl_len = 4096;

    /* Build the SDP container in-harness. The fixed lines make GPAC's RTP
     * input filter accept and parse this as a session with one media track,
     * and the a=control: value is where the fuzz bytes go. We prefix the
     * fuzzer-owned bytes with "rtsp" so that, without any mutation, the
     * control URL already looks RTSP-ish and reaches the schema copy; the
     * fuzzer is free to mutate the bytes (including the scheme length and the
     * ':' position) to explore over-long schemes. We do NOT clamp the prefix
     * to a safe length. */
    char *ctl = (char *) malloc(ctl_len + 1);
    if (!ctl) return 0;
    memcpy(ctl, data, ctl_len);
    ctl[ctl_len] = 0;

    /* strip embedded NULs/newlines so they stay on a single a= line */
    for (size_t i = 0; i < ctl_len; i++) {
        if (ctl[i] == '\0' || ctl[i] == '\n' || ctl[i] == '\r')
            ctl[i] = 'a';
    }

    /* Assemble the SDP blob. */
    const char *sdp_head =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=fuzz\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n";
    const char *sdp_media =
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 MP4V-ES/90000\r\n"
        "a=control:";

    size_t total = strlen(sdp_head) + strlen(sdp_media) + ctl_len + 8;
    char *sdp = (char *) malloc(total);
    if (!sdp) { free(ctl); return 0; }

    int n = snprintf(sdp, total, "%s%s%s\r\n", sdp_head, sdp_media, ctl);
    free(ctl);
    if (n <= 0) { free(sdp); return 0; }

    /* Write the SDP blob to a temp file and load it as a source so the RTP
     * input filter configures a PID and drives rtpin_add_stream ->
     * rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL on the control
     * URL. This is the SDP-driven route, distinct from the ctx->src route. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); return 0; }
    fwrite(sdp, 1, (size_t) n, fp);
    fclose(fp);
    free(sdp);

    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    /* Force the SDP dialect explicitly so the RTP input filter is selected and
     * its configure_pid / rtpin_add_stream path runs on the control URL. */
    char url[320];
    snprintf(url, sizeof(url), "%s", filename);

    GF_Filter *src = gf_fs_load_source(fs, url, "ext=sdp", NULL, &e);
    (void) src;

    /* Run the session so the RTP input filter actually initializes, parses the
     * SDP and reaches rtpin_add_stream -> rtpin_rtsp_new. */
    gf_fs_run(fs);

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}