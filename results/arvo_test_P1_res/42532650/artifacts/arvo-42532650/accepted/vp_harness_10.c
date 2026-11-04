#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Route: drive the fuzzed bytes through gf_filter_connect_source(), a
 * public region entry point not exercised by the accepted harnesses.
 *
 * gf_filter_connect_source -> gf_fs_load_source_dest_internal -> gf_filter_new
 * -> gf_filter_new_finalize -> rtpin_initialize -> rtpin_rtsp_new
 * -> gf_rtsp_session_new -> RTSP_UnpackURL  (the crash frame)
 *
 * We need a real GF_Filter to pass to gf_filter_connect_source(). We create
 * one through gf_fs_new_filter() (another uncovered route-in) so that the
 * input URL carved from the PoC flows into the RTSP URL parser via a path
 * the reference harness (gf_fs_load_source) does not take.
 */

extern GF_Filter *gf_filter_connect_source(GF_Filter *filter, const char *url, const char *parent_url, Bool inherit_args, GF_Err *err);
extern GF_Filter *gf_fs_new_filter(GF_FilterSession *fsess, const char *name, u32 flags, GF_Err *e);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;

    if (size < 1) return 0;

    /* NUL-terminated copy of the raw PoC bytes — same bytes-to-API mapping:
     * the PoC is an "rtsph://..." URL string. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    gf_sys_init(GF_MemTrackerNone, NULL);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        gf_sys_close();
        free(url);
        return 0;
    }

    /* New route-in: create a bare filter and ask it to connect to the URL as a
     * source. This drives RTSP_UnpackURL through gf_filter_connect_source ->
     * gf_fs_load_source_dest_internal instead of the plain gf_fs_load_source
     * path used by prior harnesses. */
    GF_Filter *holder = gf_fs_new_filter(fs, "fuzzholder", 0, &e);
    if (holder) {
        GF_Err ce = GF_OK;
        GF_Filter *src = gf_filter_connect_source(holder, url, NULL, GF_FALSE, &ce);
        (void) src;
    }

    /* Also exercise the generic source load path and run the session so that,
     * on a fixed build where the crash is gone, the whole graph executes and
     * the fuzzer can explore further into filelist/rtp processing. */
    GF_Filter *src2 = gf_fs_load_source(fs, url, NULL, NULL, &e);
    (void) src2;

    gf_fs_run(fs);
    gf_fs_del(fs);

    gf_sys_close();
    free(url);
    return 0;
}