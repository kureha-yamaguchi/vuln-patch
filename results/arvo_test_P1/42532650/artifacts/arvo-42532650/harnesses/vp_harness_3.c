#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route-in harness: drive the fuzzed URL string through the public filter
 * session source-loader (gf_fs_load_source), which internally reaches
 *   gf_fs_load_source_dest_internal -> gf_filter_new -> gf_filter_new_finalize
 *   -> rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL
 *
 * The accepted harnesses only call gf_rtsp_session_new / RTSP_UnpackURL
 * directly; here we come in through the real filter graph, exercising the
 * rtpin / filter_new / load_source frames that nothing else covers.
 *
 * The PoC is an "rtsph://..." URL; we pass the fuzzed bytes as the URL string
 * verbatim (NUL-terminated copy, no re-encoding) so the recorded seed stays a
 * valid trigger for this route.
 */

static int g_init_done = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    /* Keep inputs bounded; URL parsing paths don't need huge buffers. */
    if (size > 65536) size = 65536;

    if (!g_init_done) {
        gf_sys_init(GF_MEMORY_NO_TRACK, NULL);
        g_init_done = 1;
    }

    /* NUL-terminated copy of the fuzzed bytes to use as a URL. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Build a real filter session and drive the URL as a source. This takes
     * the direct route into the uncovered region frames (rtpin_rtsp_new,
     * gf_filter_new_finalize, gf_fs_load_source_dest_internal) before the
     * anchored RTSP_UnpackURL call happens deep inside rtpin_initialize. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Err e = GF_OK;

        /* Primary route: public source loader. */
        GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
        (void) src;

        /* Sibling probe: the "is supported source" query reaches the same
         * gf_fs_load_source_dest_internal entry via a different argument set
         * (probe_only path), giving an alternate way into RTSP_UnpackURL. */
        (void) gf_fs_is_supported_source(fs, url, NULL);

        gf_fs_del(fs);
    }

    free(url);
    return 0;
}