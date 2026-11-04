#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* public RTSP API (declared in gpac/filters.h chain via ietf headers pulled in by the build).
   Declare the prototypes we use explicitly to be safe; they are GF_EXPORT public symbols. */
typedef struct __tag_rtsp_session GF_RTSPSession;
GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
void gf_rtsp_session_del(GF_RTSPSession *sess);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    gf_sys_init(GF_MEMORY_NORMAL, NULL);

    /* Build a NUL-terminated URL string straight from the fuzzed bytes.
       The PoC itself starts with "rtsph://..." so when the seed is used verbatim
       the resulting string IS the PoC url, preserving its bytes-to-API mapping. */
    char *url = (char *)malloc(size + 1);
    if (!url) { gf_sys_close(); return 0; }
    memcpy(url, data, size);
    url[size] = 0;

    /* ---- Route 1 (NEW): drive the same bytes into RTSP_UnpackURL through the
       filter graph using gf_filter_connect_source, an uncovered public entry
       point, rather than gf_fs_load_source. We build a parent "filelist" source
       filter and ask it to connect the fuzzed URL as a sub-source, which lands
       in gf_fs_load_source_dest_internal -> gf_filter_new -> rtpin_initialize
       -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL. ---- */
    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Err e = GF_OK;
            /* a lightweight, always-available source filter to act as parent */
            GF_Filter *parent = gf_fs_load_filter(fs, "inspect", &e);
            if (parent) {
                /* connect_source is the uncovered route into the region */
                gf_filter_connect_source(parent, url, NULL, GF_FALSE, &e);
            }
            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    /* ---- Route 2 (NEW): reach RTSP_UnpackURL via gf_rtsp_load_service_name,
       the *other* caller of RTSP_UnpackURL (per call graph), which no accepted
       harness exercises. First create a session from a benign URL, then feed
       the fuzzed URL into load_service_name so the overflow site is re-entered
       along a different frame. ---- */
    {
        char base[] = "rtsp://127.0.0.1/a";
        GF_RTSPSession *sess = gf_rtsp_session_new(base, 554);
        if (sess) {
            /* this re-invokes RTSP_UnpackURL on an attacker-controlled URL */
            gf_rtsp_load_service_name(sess, url);
            gf_rtsp_session_del(sess);
        }
    }

    free(url);
    gf_sys_close();
    return 0;
}