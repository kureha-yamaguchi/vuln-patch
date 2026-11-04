#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * Route into RTSP_UnpackURL via the public filter-session API.
 *
 * The recorded PoC is an "rtsph://..." URL fed to the rtp input filter, which
 * reaches gf_rtsp_session_new -> RTSP_UnpackURL. Earlier harnesses drove this
 * through gf_fs_load_source() after writing the bytes to a file. This harness
 * takes a DIFFERENT public route:
 *   - gf_fs_is_supported_source() : exercises the probe path into
 *       gf_fs_load_source_dest_internal (an uncovered route-in), AND
 *   - gf_fs_load_source() directly on the fuzzed URL string (no temp file),
 *       then gf_fs_run() + gf_fs_stop() (uncovered crash-frame entry points).
 *
 * The fuzzed bytes are used verbatim as the NUL-terminated URL string so that
 * the recorded PoC ("rtsph://...") maps straight through to RTSP_UnpackURL.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;

    if (size < 8) return 0;
    if (size > 65536) return 0;

    /* Build a NUL-terminated URL string from the raw bytes (no re-encoding). */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Only drive RTSP-schemed inputs deeper; others just get probed cheaply. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { free(url); return 0; }

    /* Route 1: probe path into gf_fs_load_source_dest_internal (for_source). */
    gf_fs_is_supported_source(fs, url, NULL);

    /* Route 2: actually load the source, driving the RTSP session creation
       path (gf_fs_load_source -> ... -> rtpin_rtsp_new -> gf_rtsp_session_new
       -> RTSP_UnpackURL). */
    e = GF_OK;
    gf_fs_load_source(fs, url, NULL, NULL, &e);

    /* Run the session so filelist/process/thread frames execute on the fixed
       build (where the known crash is gone). */
    gf_fs_run(fs);
    gf_fs_stop(fs);

    gf_fs_del(fs);
    free(url);
    return 0;
}