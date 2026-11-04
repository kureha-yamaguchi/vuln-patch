#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int g_init = 0;

/* Build an rtsp-family destination URL so the destination resolver
   (for_source=FALSE) path in gf_fs_load_source_dest_internal hands the
   string into the rtp filter and thence into RTSP_UnpackURL's unbounded
   schema[] copy. The over-long scheme (bytes before ':') is fuzzer-owned. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }

    /* carve: use the whole fuzz buffer as the URL scheme/body.
       The PoC begins "rtsph://:-1.1701..." so passing (data,size) as the
       URL string keeps the bytes-to-API mapping identical to the seed. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    /* Create an explicit custom filter and connect a DESTINATION to it.
       gf_filter_connect_destination -> gf_fs_load_source_dest_internal
       (for_source=FALSE) -> gf_filter_new_finalize -> rtpin_initialize
       -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL.
       This is a route no accepted harness walks (connect_destination,
       the for_source=FALSE branch, new_filter wrapper). */
    GF_Err e = GF_OK;
    GF_Filter *custom = gf_fs_new_filter(fs, "fuzzcustom", 0, &e);
    if (custom) {
        GF_Err de = GF_OK;
        gf_filter_connect_destination(custom, url, &de);
    }

    /* Also exercise the source side of the same unbounded copy by letting
       the session run once, so any filter created during resolution gets
       initialized (reaching rtpin_initialize on the fixed build where the
       original crash is gone). */
    gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}