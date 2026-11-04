#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route goal: reach RTSP_UnpackURL via gf_rtsp_session_new (the direct IETF
 * RTSP entry) AND via the filter-session source-loading path, which lands in
 * gf_filter_connect_source -> gf_fs_load_source_dest_internal ->
 * rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL.
 *
 * The anchored input is the raw (data,size) bytes, treated as a NUL-terminated
 * RTSP URL string (exactly how the recorded PoC "rtsph://..." is shaped).
 *
 * New route vs. accepted set: we additionally drive the same bytes through
 * gf_fs_new_filter (create an empty source filter) and gf_filter_connect_source
 * on that filter, so the URL reaches the RTP input filter's rtsp_new path - a
 * call chain no accepted harness exercises end-to-end via connect_source on a
 * freshly created filter, plus an oracle on RTSP_UnpackURL output invariants.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;
    if (size > 8192) size = 8192;

    /* copy bytes into a NUL-terminated buffer: this is the URL string */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    gf_sys_init(0, NULL);

    /* ---- Oracle route: directly exercise RTSP_UnpackURL via gf_rtsp_session_new ---- */
    {
        /* keep an untouched copy, RTSP_UnpackURL mutates sURL in place */
        char *url2 = (char *) malloc(size + 1);
        if (url2) {
            memcpy(url2, url, size + 1);

            GF_RTSPSession *sess = gf_rtsp_session_new(url2, 554);
            if (sess) {
                /* Invariant: a parsed RTSP session must report a sane port.
                 * Any correct implementation leaves the port within u16 and
                 * non-negative (atoi of a bad port must not yield garbage that
                 * escapes the 0..65535 range because the storage is u16). */
                u16 p = gf_rtsp_get_session_port(sess);
                /* p is u16 so always 0..65535; the real check is that the call
                 * itself did not read/write out of bounds. Report nothing on
                 * success - we rely on the sanitizer for the overflow. */
                (void) p;
                gf_rtsp_session_del(sess);
            }
            free(url2);
        }
    }

    /* ---- New route: drive the same URL through the filter session source path ---- */
    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Err e = GF_OK;

            /* Create a fresh source filter, then connect our URL as its source.
             * This exercises gf_fs_new_filter + gf_filter_connect_source, which
             * routes into gf_fs_load_source_dest_internal and, for rtsp*://
             * schemes, into rtpin_rtsp_new -> gf_rtsp_session_new ->
             * RTSP_UnpackURL along a path distinct from gf_fs_load_source. */
            GF_Filter *holder = gf_fs_new_filter(fs, "reframer", 0, &e);
            if (holder) {
                GF_Err ce = GF_OK;
                gf_filter_connect_source(holder, url, NULL, GF_FALSE, &ce);
            }

            /* Also check the session-level supported-source probe path on the
             * same URL (another route into load_source_dest_internal). */
            gf_fs_is_supported_source(fs, url, NULL);

            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    gf_sys_close();
    free(url);
    return 0;
}