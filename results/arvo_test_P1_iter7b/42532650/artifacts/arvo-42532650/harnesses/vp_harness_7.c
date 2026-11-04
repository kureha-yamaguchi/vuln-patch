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
    if (size == 0) return 0;
    if (size > 65536) return 0;

    if (!g_init) {
        gf_sys_init(GF_MEMORY_NONE, NULL);
        g_init = 1;
    }

    /* The PoC bytes ARE the URL string ("rtsph://:-1.1701...aaaa..."), whose
       scheme-prefix (text before first ':') overflows the fixed schema[10]
       buffer in RTSP_UnpackURL. We carve the URL directly from the fuzz
       bytes, NUL-terminate it, and hand it to gf_fs_load_source so the rtp
       input filter's rtpin_initialize forwards ctx->src straight into
       rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL.

       This is the H4 "direct rtsp source load (no filelist wrapper)" route:
       we never write a temp file, we never go through the filelist filter,
       we drive the URL string straight into gf_fs_load_source. */

    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(GF_FS_FLAG_NON_BLOCKING);
    if (!fs) {
        free(url);
        return 0;
    }

    /* Primary anchored route: load the fuzz-derived URL as a source.
       gf_fs_load_source -> gf_fs_load_source_dest_internal ->
       gf_filter_new -> gf_filter_new_finalize -> rtpin_initialize ->
       rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL. */
    GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    (void) src;

    /* Run the session once so any deferred filter initialize path is
       exercised (rtp filter init happens during load/finalize, but running
       drives the scheduler through gf_fs_thread_proc / process tasks). */
    gf_fs_run(fs);

    gf_fs_stop(fs);
    gf_fs_del(fs);
    free(url);
    return 0;
}