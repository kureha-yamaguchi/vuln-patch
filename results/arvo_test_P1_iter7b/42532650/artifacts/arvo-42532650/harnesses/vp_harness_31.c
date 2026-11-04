#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static void ensure_init(void) {
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }
}

/*
 * H3: SDP-driven RTSP control URL route.
 *
 * We build a minimal SDP document whose a=control: line carries a URL with a
 * fuzzer-controlled scheme/prefix (potentially far longer than 9 chars). The
 * SDP is written to a temp file and loaded as a source; the rtp input filter
 * parses the SDP, declares a PID, and during configure calls
 * rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL
 * with that control URL. This reaches the unbounded schema[] copy through the
 * SDP/stream-setup branch, NOT through ctx->src, and uses the SDP front door
 * (gf_fs_load_source on an .sdp file + full session run) which the prior
 * harnesses did not drive into this region.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    /* carve: use the whole fuzz payload as the control URL text.
       Keep a sane upper bound so we don't build megabyte SDPs. */
    size_t ctl_len = size;
    if (ctl_len > 4096) ctl_len = 4096;

    char *ctl = (char *)malloc(ctl_len + 1);
    if (!ctl) return 0;
    if (ctl_len) memcpy(ctl, data, ctl_len);
    ctl[ctl_len] = 0;

    /* strip embedded newlines / CR / NUL-adjacent control chars that would
       break the single a=control: line; map them to 'a' so scheme length
       (chars before first ':') stays fuzzer-controlled. */
    for (size_t i = 0; i < ctl_len; i++) {
        unsigned char c = (unsigned char)ctl[i];
        if (c == '\r' || c == '\n' || c == 0)
            ctl[i] = 'a';
    }

    /* If the fuzzer hasn't produced a usable control value, seed a long-scheme
       rtsp-like default so the route is exercised from the very first inputs. */
    if (ctl_len == 0) {
        free(ctl);
        const char *def = "rtsph://:-1.17014118346046923173168730371588aaaaaaaaaaaaaa";
        ctl_len = strlen(def);
        ctl = (char *)malloc(ctl_len + 1);
        if (!ctl) return 0;
        memcpy(ctl, def, ctl_len + 1);
    }

    /* Build a minimal SDP. The session-level a=control: carries the URL that
       becomes session_control; the media-level a=control: exercises
       rtpin_add_stream's per-stream control path. We feed the fuzz bytes to the
       session-level control so it flows into rtpin_rtsp_new. */
    static const char *hdr =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=fuzz\r\n"
        "t=0 0\r\n"
        "a=control:";
    static const char *mid =
        "\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=control:";
    static const char *tail =
        "\r\n";

    size_t need = strlen(hdr) + ctl_len + strlen(mid) + ctl_len + strlen(tail) + 1;
    char *sdp = (char *)malloc(need);
    if (!sdp) { free(ctl); return 0; }

    size_t off = 0;
    size_t n;
    n = strlen(hdr); memcpy(sdp + off, hdr, n); off += n;
    memcpy(sdp + off, ctl, ctl_len); off += ctl_len;
    n = strlen(mid); memcpy(sdp + off, mid, n); off += n;
    memcpy(sdp + off, ctl, ctl_len); off += ctl_len;
    n = strlen(tail); memcpy(sdp + off, tail, n); off += n;
    sdp[off] = 0;

    size_t sdp_bytes = off; /* exact content length, no trailing NUL written */

    /* Write the SDP to a temp file with an .sdp extension so GPAC's probing
       routes it to the rtp input (SDP demux) filter, which triggers
       configure_pid -> rtpin_add_stream -> rtpin_rtsp_new. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); free(ctl); return 0; }
    if (sdp_bytes) fwrite(sdp, 1, sdp_bytes, fp);
    fclose(fp);

    free(sdp);
    free(ctl);

    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        /* Load the SDP as a source. This is the NEW route: the rtp input filter
           parses the SDP and drives rtpin_add_stream with the a=control URL,
           reaching RTSP_UnpackURL through the stream-setup branch rather than
           ctx->src. */
        GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        (void)src;
        /* Running the session lets configure_pid / process tasks execute the
           SDP -> rtpin_add_stream -> rtpin_rtsp_new path. */
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    return 0;
}