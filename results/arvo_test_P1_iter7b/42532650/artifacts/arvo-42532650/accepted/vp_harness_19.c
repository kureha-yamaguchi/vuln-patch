#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    if (size == 0) return 0;

    /* Keep the reference harness's byte-to-API mapping for the PoC:
       the PoC bytes ARE the source URL string ("rtsph://:-1.1701...aaaa...").
       The reference harness wrote them to a file and loaded them as a source;
       here we drive the SAME bytes directly into the connect-source path via
       a JS-style load_source route (gf_fs_new_filter + gf_filter_connect_source),
       which is the H8 front door (jsf_filter_load_filter -> gf_filter_connect_source). */

    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    /* New route: create a real filter instance (public entry point not used by
       the anchor harness) to act as the connecting filter, mimicking the JS
       binding's jsf->filter that jsf_filter_load_filter forwards into
       gf_filter_connect_source. */
    GF_Err e = GF_OK;
    GF_Filter *jsfilt = gf_fs_new_filter(fs, "fuzz_js_proxy", 0, &e);

    if (jsfilt) {
        GF_Err ce = GF_OK;
        /* This is exactly what jsf_filter_load_filter (JSF_FINST_SOURCE) does:
           gf_filter_connect_source(jsf->filter, url, parent, inherit, &e).
           The raw PoC URL (over-long scheme before ':') flows straight into
           gf_fs_load_source_dest_internal -> rtp filter -> gf_rtsp_session_new
           -> RTSP_UnpackURL, the unbounded schema[] copy. */
        gf_filter_connect_source(jsfilt, url, NULL, GF_FALSE, &ce);

        /* also exercise the inherit-args branch (different internal path in
           gf_filter_connect_source) with the same bytes */
        GF_Err ce2 = GF_OK;
        gf_filter_connect_source(jsfilt, url, NULL, GF_TRUE, &ce2);
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    free(url);
    return 0;
}