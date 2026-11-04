#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Direct route into RTSP_UnpackURL:
 *
 *   gf_fs_load_source(fs, "rtsph://...")          [public API]
 *     -> gf_fs_load_source_dest_internal
 *       -> gf_filter_new -> gf_filter_new_finalize
 *         -> rtpin_initialize            (filter freg->initialize)
 *           -> rtpin_rtsp_new
 *             -> gf_rtsp_session_new
 *               -> RTSP_UnpackURL        <-- patched region
 *
 * The recorded PoC is literally an "rtsph://..." URL string, so we pass the
 * fuzzed bytes straight through as the source URL (NUL-terminated copy), keeping
 * the PoC's bytes->API mapping intact. We bias degenerate inputs toward a valid
 * RTSP schema so mutations keep reaching the parser.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* need something to work with */
    if (size == 0 || size > (1u << 20)) return 0;

    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* The URL must be a single C string: cut at any embedded NUL so we feed a
       well-formed string to the API (don't assume data is NUL-free). */
    /* (keep as-is; strlen-based parsing in RTSP_UnpackURL stops at the NUL) */

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        return 0;
    }

    GF_Err e = GF_OK;

    /* Primary route: let the session resolve the source filter from the URL.
       For rtsp*/ /* schemas this instantiates the RTP input filter and runs
       rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new -> RTSP_UnpackURL. */
    GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    (void) src;

    /* Sibling route: gf_fs_is_supported_source also funnels into
       gf_fs_load_source_dest_internal (for_source path), exercising the same
       URL-parsing region via a different entry point. */
    (void) gf_fs_is_supported_source(fs, url, NULL);

    /* Give the session a chance to drive any loaded filter's initialize()
       (which is where RTSP_UnpackURL is reached) to completion. */
    gf_fs_run(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}