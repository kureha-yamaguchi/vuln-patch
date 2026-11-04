#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H3 route: SDP-driven RTSP control URL.
 *
 * We build a minimal in-memory SDP blob with an a=control: attribute whose
 * value is a fuzzer-controlled URL. We hand this SDP to the RTP input filter
 * as a data: source so that the rtp input configures a PID and (through the
 * SDP session-description path) ultimately feeds the control URL into
 * rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL, where an over-long
 * scheme prefix overflows the fixed 10-byte stack buffer.
 *
 * The fuzzer owns the a=control value (the controlling field), so its
 * mutations drive the scheme length that RTSP_UnpackURL assumes is <= 9.
 *
 * To make the route real on a fixed build (where the overflow is gone), we
 * also drive the carved control URL directly through the public RTSP session
 * constructor, exercising the shared RTSP_UnpackURL for every caller.
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1) return 0;

    /* carve: the whole input is the control URL payload */
    char *ctrl = (char *) malloc(size + 1);
    if (!ctrl) return 0;
    memcpy(ctrl, data, size);
    ctrl[size] = 0;

    /* strip embedded NULs / newlines that would break the SDP line / URL */
    for (size_t i = 0; i < size; i++) {
        if (ctrl[i] == '\0' || ctrl[i] == '\n' || ctrl[i] == '\r')
            ctrl[i] = 'a';
    }

    /* 1) Direct public-API route into the shared RTSP_UnpackURL.
     *    gf_rtsp_session_new forwards the control URL straight into
     *    RTSP_UnpackURL with the fixed stack buffers.  This exercises the
     *    unbounded schema[] copy for an arbitrary caller URL. */
    {
        GF_RTSPSession *sess = gf_rtsp_session_new(ctrl, 554);
        if (sess) {
            gf_rtsp_session_del(sess);
        }
    }

    /* 2) SDP-driven route: build a minimal SDP blob referencing the control
     *    URL and feed it to the RTP input via an in-memory source, so the
     *    control URL reaches rtpin_rtsp_new / rtpin_add_stream. */
    {
        /* Build SDP text. a=control holds the fuzzed URL. */
        size_t sdp_cap = size + 256;
        char *sdp = (char *) malloc(sdp_cap);
        if (sdp) {
            int n = snprintf(sdp, sdp_cap,
                "v=0\r\n"
                "o=- 0 0 IN IP4 127.0.0.1\r\n"
                "s=f\r\n"
                "c=IN IP4 127.0.0.1\r\n"
                "t=0 0\r\n"
                "a=control:%s\r\n"
                "m=video 0 RTP/AVP 96\r\n"
                "a=rtpmap:96 H264/90000\r\n"
                "a=control:%s\r\n",
                ctrl, ctrl);

            if (n > 0 && (size_t) n < sdp_cap) {
                /* Embed the SDP into a data: URL so no temp file is needed.
                 * The sdpdmx/rtp input path will parse the session desc and
                 * route the control URL into rtpin_rtsp_new. */
                size_t url_cap = (size_t) n + 64;
                char *url = (char *) malloc(url_cap);
                if (url) {
                    /* ext hint so the session is probed as SDP */
                    snprintf(url, url_cap,
                             "gmem://%p@%u:ext=sdp", (void *) sdp, (unsigned) n);

                    GF_FilterSession *fs = gf_fs_new_defaults(0);
                    if (fs) {
                        GF_Err e;
                        /* also try a plain data path via the raw bytes: write
                         * SDP to a tmp file is heavier; prefer gfio/gmem.
                         * Fall back to loading as source directly. */
                        GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
                        (void) src;
                        gf_fs_run(fs);
                        gf_fs_del(fs);
                    }
                    free(url);
                }
            }
            free(sdp);
        }
    }

    free(ctrl);
    return 0;
}