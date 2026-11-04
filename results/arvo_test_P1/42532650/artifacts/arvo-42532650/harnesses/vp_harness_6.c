#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* public RTSP API declared in gpac headers */
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;

    gf_sys_init(GF_MemTrackerNone, NULL);

    /* ---- Route 1: drive the fuzzed bytes directly through the RTSP URL
       parser via the public gf_rtsp_session_new() entry point. This reaches
       RTSP_UnpackURL on a different route than gf_fs_load_source. ---- */
    {
        char *url = (char *) malloc(size + 1);
        if (url) {
            memcpy(url, data, size);
            url[size] = 0;

            /* exercise several default-port values parsed from first byte,
               to vary the port-handling path inside RTSP_UnpackURL /
               gf_rtsp_session_new */
            u16 default_port = (u16) data[0];

            GF_RTSPSession *sess = gf_rtsp_session_new(url, default_port);
            if (sess) {
                gf_rtsp_session_del(sess);
            }

            /* second call with a different default port to drive the
               re-entrant / repeated-use path */
            sess = gf_rtsp_session_new(url, 554);
            if (sess) {
                gf_rtsp_session_del(sess);
            }

            free(url);
        }
    }

    /* ---- Route 2: drive the same bytes through the filter session as a
       URL, so that gf_filter_connect_source / gf_fs_load_source_dest_internal
       and the rtp/rtsp filter chain can be reached with an rtsp:// style
       input. ---- */
    {
        char *url = (char *) malloc(size + 1);
        if (url) {
            memcpy(url, data, size);
            url[size] = 0;

            GF_FilterSession *fs = gf_fs_new_defaults(0);
            if (fs) {
                GF_Err e = GF_OK;
                GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
                (void) src;
                (void) e;
                gf_fs_del(fs);
            }
            free(url);
        }
    }

    gf_sys_close();
    return 0;
}