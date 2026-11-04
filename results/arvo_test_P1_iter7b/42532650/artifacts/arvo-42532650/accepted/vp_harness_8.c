#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* H4: rtpin_initialize — reach RTSP_UnpackURL via a DIRECT rtsp-family source
 * load (no filelist wrapper). We build the URL container ourselves: emit the
 * "rtsph://" scheme magic so the rtp input filter is selected, then splice the
 * fuzz bytes into the part that becomes the schema/scheme prefix and the rest
 * of the URL, giving libFuzzer control of the number of characters before the
 * first ':' (the overflow-controlling field).
 *
 * The anchor PoC bytes begin "rtsph://" — by passing the fuzz bytes directly
 * as the URL string to gf_fs_load_source (same bytes-to-API mapping as the
 * reference harness's file contents), the recorded PoC still drives the exact
 * same scheme into RTSP_UnpackURL.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }

    if (size == 0) return 0;
    /* keep it small/fast */
    if (size > 65536) size = 65536;

    /* NUL-terminate the fuzz bytes to use them as a URL string (the reference
     * harness wrote these very bytes to a file and let the source loader read
     * them; here we hand them to the source loader directly as the URL). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* strip embedded NULs so the whole fuzzed prefix is seen as one string */
    for (size_t i = 0; i < size; i++) {
        if (url[i] == 0) url[i] = 'a';
    }

    GF_FilterSession *fs = gf_fs_new_defaults(GF_FS_FLAG_NON_BLOCKING);
    if (!fs) {
        free(url);
        return 0;
    }

    GF_Err e;
    /* Direct source load of the fuzz-derived URL: this routes an rtsp-family
     * URL into rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new ->
     * RTSP_UnpackURL, the H4 path, without the filelist wrapper the PoC used. */
    gf_fs_load_source(fs, url, NULL, NULL, &e);

    /* Run once to let the rtp input filter initialize (the crash happens during
     * filter initialize, before any real processing). */
    gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}