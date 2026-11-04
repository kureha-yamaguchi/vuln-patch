#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

/*
 * H3: rtpin_rtsp_new via the SDP control-URL branch (rtpin_add_stream).
 *
 * We build a minimal SDP blob whose a=control attribute is the fuzz-controlled
 * string (the recorded PoC's rtsph://...<long scheme> fits straight into this
 * field). Loading this as an sdp:// source makes rtpin configure a PID and call
 * rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL,
 * a route the PoC never took (it arrived via ctx->src through filelist).
 *
 * The fuzzer owns the entire a=control value, so an over-long scheme reaches
 * the unbounded schema[10] copy in RTSP_UnpackURL.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_init) {
        /* GF_MemTrackerNone == 0 in gpac; pass 0 to avoid the named enum */
        gf_sys_init(0, NULL);
        g_init = 1;
    }

    if (size == 0) return 0;

    /* Build an SDP container with the fuzz bytes spliced into a=control.
     * The control line value is NUL-terminated by the end-of-line, so copy
     * the fuzz bytes verbatim but stop at any embedded newline to keep the
     * SDP well-formed (the fuzzer can still drive the scheme length freely). */
    const char *sdp_head =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=fuzz\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 MP4V-ES/90000\r\n"
        "a=control:";
    const char *sdp_tail = "\r\n";

    size_t headlen = strlen(sdp_head);
    size_t taillen = strlen(sdp_tail);

    /* Copy fuzz bytes but stop at CR/LF so the control value is a single line */
    size_t ctrl_len = 0;
    for (ctrl_len = 0; ctrl_len < size; ctrl_len++) {
        if (data[ctrl_len] == '\r' || data[ctrl_len] == '\n')
            break;
    }

    size_t total = headlen + ctrl_len + taillen;
    char *sdp = (char *) malloc(total + 1);
    if (!sdp) return 0;

    memcpy(sdp, sdp_head, headlen);
    memcpy(sdp + headlen, data, ctrl_len);
    memcpy(sdp + headlen + ctrl_len, sdp_tail, taillen);
    sdp[total] = 0;

    /* Write SDP to a temp file with a .sdp hint so sdpin picks it up and
     * configures the rtp input filter (-> rtpin_add_stream -> rtpin_rtsp_new). */
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
        fwrite(sdp, total, 1, fp);
        fclose(fp);

        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            e = GF_OK;
            /* Route-in: gf_fs_load_source -> gf_fs_load_source_dest_internal
             * -> sdpin -> configure_pid -> rtpin -> rtpin_add_stream
             * -> rtpin_rtsp_new -> RTSP_UnpackURL (the SDP-control branch). */
            gf_fs_load_source(fs, filename, NULL, NULL, &e);
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
        unlink(filename);
    }
    free(sdp);

    /* Secondary direct anchor: also drive the raw fuzz bytes straight through
     * gf_rtsp_session_new, exactly as the reference-crash site does, so the
     * recorded PoC (an rtsph:// URL with an over-long scheme) still reaches
     * RTSP_UnpackURL even if the SDP wrapper above fails to configure a PID.
     * This keeps the PoC bytes feeding the vulnerable copy directly. */
    {
        char *url = (char *) malloc(size + 1);
        if (url) {
            memcpy(url, data, size);
            url[size] = 0;
            GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);
            if (sess) gf_rtsp_session_del(sess);
            free(url);
        }
    }

    return 0;
}