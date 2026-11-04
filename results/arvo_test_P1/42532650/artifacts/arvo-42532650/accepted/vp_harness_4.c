#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Sibling-bug probe for the RTSP_UnpackURL stack-buffer-overflow.
 *
 * Root cause: RTSP_UnpackURL copies the schema part of the URL into a fixed
 * 10-byte stack buffer (char schema[10]) with no bound check in the
 * "while (i<=strlen(sURL)) { ... schema[i] = sURL[i]; i++; }" loop. Any URL
 * whose part before the first ':' is >= 10 bytes overflows.
 *
 * The accepted harnesses call gf_rtsp_session_new / RTSP_UnpackURL directly.
 * This harness opens a DIFFERENT, more realistic route into the same region:
 * it drives the fuzzed bytes through the public filter-session API as an
 * "rtsp://"-style source URL, so the URL travels
 *   gf_fs_load_source -> gf_fs_load_source_dest_internal -> gf_filter_new ->
 *   gf_filter_new_finalize -> rtpin_initialize -> rtpin_rtsp_new ->
 *   gf_rtsp_session_new -> RTSP_UnpackURL
 * i.e. the full crash call chain the reference harness never reached, because
 * it only loaded a local file, not an rtsp URL.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;

    /* keep the PoC bytes-to-API mapping: the PoC is itself an rtsp URL string,
       so pass it straight through as a NUL-terminated URL. */
    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* strip embedded NULs so the whole fuzzed buffer reaches the URL parser */
    for (size_t i = 0; i < size; i++) {
        if (url[i] == 0) url[i] = ' ';
    }

    /* init the gpac system layer; harmless if already done */
    gf_sys_init(GF_MemTrackerNone, NULL);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        gf_sys_close();
        return 0;
    }

    /* Route 1: load the fuzzed URL as a source filter. For an rtsp(h)://
       URL this instantiates the rtpin filter whose initialize() calls
       gf_rtsp_session_new -> RTSP_UnpackURL with the raw URL. */
    e = GF_OK;
    GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    (void) src;

    /* Route 2: probe support for the same URL (a different sibling entry point
       into gf_fs_load_source_dest_internal via gf_fs_is_supported_source). */
    gf_fs_is_supported_source(fs, url, NULL);

    /* Run the session so any deferred source connection / initialize task
       actually executes on the session thread (gf_fs_thread_proc ->
       gf_filter_process_task), driving the parse path to completion. */
    gf_fs_run(fs);

    gf_fs_del(fs);

    free(url);
    gf_sys_close();
    return 0;
}