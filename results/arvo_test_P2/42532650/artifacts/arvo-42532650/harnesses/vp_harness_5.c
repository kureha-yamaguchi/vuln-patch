#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Drive the fuzzed bytes directly as an RTSP URL string into the source-probe
 * path. Accepted harnesses feed a *filename* on disk, so the bytes travel via
 * filelist/file parsing. Here we instead carry the bytes as the URL argument
 * itself, reaching RTSP_UnpackURL through gf_fs_is_supported_source (uncovered)
 * and gf_fs_load_source's direct URL path -> gf_fs_load_source_dest_internal
 * -> gf_filter_new -> rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new
 * -> RTSP_UnpackURL, without going through filelist_* at all. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    /* keep inputs bounded so the fuzzer explores URL shapes rather than giant blobs */
    if (size > 65536) size = 65536;

    /* NUL-terminate the fuzzed bytes into a URL string (no re-encoding) */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    GF_Err e = GF_OK;

    /* NEW ROUTE: probe support for the URL directly. This calls
     * gf_fs_is_supported_source -> gf_fs_load_source_dest_internal with the raw
     * fuzzed bytes as 'url', a project function no accepted harness drives with
     * an in-memory RTSP URL. */
    (void) gf_fs_is_supported_source(fs, url, NULL);

    /* Then actually load it as a source so the rtp/rtsp filter is instantiated
     * and rtpin_initialize -> gf_rtsp_session_new -> RTSP_UnpackURL runs on the
     * same fuzzed bytes. */
    GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    (void) src;

    /* run the session so any pending connection/process tasks execute
     * (reaches gf_fs_run / gf_fs_thread_proc / gf_filter_process_task). */
    gf_fs_run(fs);
    gf_fs_stop(fs);
    gf_fs_del(fs);

    free(url);
    return 0;
}