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
 * We build a minimal SDP blob in memory whose a=control attribute is a
 * caller-controlled RTSP URL with an over-long scheme/prefix (the bytes
 * before the first ':').  We load it as a source ("sdp://..."-equivalent
 * via a temp .sdp file) so the rtp input filter configures a PID and
 * eventually calls rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new
 * -> RTSP_UnpackURL, hitting the unbounded schema[] copy through a stream
 * setup path the recorded PoC never took.
 *
 * The fuzzer owns the a=control value (carved from the fuzz bytes), so it
 * can drive an arbitrarily long scheme into the stack buffer.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    if (size < 1) return 0;

    /* Carve the control URL from the fuzz bytes: whole payload, NUL-terminated,
       with embedded newlines/control bytes neutralised so the SDP stays
       single-line for the a=control attribute. */
    char *ctrl = (char *) malloc(size + 1);
    if (!ctrl) return 0;
    for (size_t i = 0; i < size; i++) {
        unsigned char c = data[i];
        if (c == '\r' || c == '\n' || c == 0) c = 'a';
        ctrl[i] = (char) c;
    }
    ctrl[size] = 0;

    /* Build a minimal SDP that declares one media and sets its control URL to
       the fuzzer-supplied (over-long-scheme) RTSP URL. */
    const char *sdp_hdr =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=fuzz\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "a=control:";

    /* Give the session-level control an rtsp:// base too, then the media line
       carries the fuzzer URL as its own a=control. */
    const char *sdp_media =
        "\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 MP4V-ES/90000\r\n"
        "a=control:";

    size_t need = strlen(sdp_hdr) + strlen("rtsp://127.0.0.1/\r\n")
                + strlen(sdp_media) + strlen(ctrl) + strlen("\r\n") + 1;

    char *sdp = (char *) malloc(need);
    if (!sdp) { free(ctrl); return 0; }

    /* Compose carefully with bounded writes; track exact byte count. */
    size_t off = 0;
    size_t cap = need;
    #define APPEND(s) do { \
        size_t _l = strlen(s); \
        if (off + _l < cap) { memcpy(sdp + off, (s), _l); off += _l; } \
    } while (0)

    APPEND(sdp_hdr);
    APPEND("rtsp://127.0.0.1/");
    APPEND(sdp_media);
    APPEND(ctrl);
    APPEND("\r\n");
    #undef APPEND
    sdp[off] = 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.sdp", getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
        /* off is the exact content length; write exactly that many bytes. */
        fwrite(sdp, 1, off, fp);
        fclose(fp);

        GF_Err e;
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            /* Route into the region: load the SDP as a source, which configures
               the rtp input filter and drives it into rtpin_add_stream ->
               rtpin_rtsp_new with the over-long control URL. */
            gf_fs_load_source(fs, filename, NULL, NULL, &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
        unlink(filename);
    }

    /* Also exercise the narrowest public surface directly with the carved URL,
       so the fuzzer can drive the unbounded schema copy even if SDP routing
       rejects the input. This is a real second route into gf_rtsp_session_new. */
    {
        GF_RTSPSession *sess = gf_rtsp_session_new(ctrl, 554);
        if (sess) gf_rtsp_session_del(sess);
    }

    free(sdp);
    free(ctrl);
    return 0;
}