#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;

    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    /* Carve a NUL-terminated URL string from the fuzz bytes.
       Keep the PoC bytes-to-API mapping: the whole buffer IS the URL,
       no length prefix, no re-encoding. The PoC "rtsph://:-1.17..."
       is itself a valid such URL. */
    char *url = (char *)malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* New route: drive the RTSP *output/server* filter (out_rtsp) as the
       front-end, then connect a source off it. This reaches
       gf_filter_connect_source -> gf_fs_load_source_dest_internal ->
       ... -> RTSP_UnpackURL through the server-side filter object,
       a path distinct from the filelist/in_rtp source chain. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    /* Load the RTSP server (output) filter: this is the parallel caller
       site (rtspout_load_media_service) front door. Loading it as a
       filter gives us a GF_Filter* whose connect_source path we drive. */
    GF_Filter *rtspout = gf_fs_load_filter(fs, "rtspout", &e);

    if (rtspout) {
        /* Server-side: connect an arbitrary client-supplied src URL.
           This is gf_filter_connect_source off the out_rtsp filter,
           feeding the over-long-scheme URL straight toward
           RTSP_UnpackURL via the server path rather than the PoC's
           filelist/in_rtp source path. */
        GF_Err ce = GF_OK;
        gf_filter_connect_source(rtspout, url, NULL, GF_FALSE, &ce);
    } else {
        /* Fallback route if rtspout is unavailable in this build:
           use a destination-side load which also resolves URLs through
           gf_fs_load_source_dest_internal (for_source path differs). */
        GF_Filter *sink = gf_fs_load_filter(fs, "inspect", &e);
        if (sink) {
            GF_Err ce = GF_OK;
            gf_filter_connect_source(sink, url, NULL, GF_FALSE, &ce);
        }
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    free(url);
    return 0;
}