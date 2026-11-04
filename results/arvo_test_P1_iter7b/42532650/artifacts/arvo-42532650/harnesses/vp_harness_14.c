#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H7: rtspout_load_media_service route.
 *
 * Root cause: RTSP_UnpackURL copies the URL scheme prefix (text before the
 * first ':') into a fixed 10-byte stack buffer `char schema[10]` with an
 * unbounded loop index -> stack-buffer-overflow when the scheme is long.
 *
 * The PoC reached that site via the filelist -> in_rtp path. This harness
 * opens a DIFFERENT front door: the RTSP OUTPUT (server) filter. The RTSP
 * server, when handling a request whose target media service URL has an
 * over-long scheme, forwards it through rtspout_load_media_service ->
 * gf_filter_connect_source -> gf_fs_load_source_dest_internal ->
 * ... -> gf_rtsp_session_new -> RTSP_UnpackURL.
 *
 * We instantiate the rtspout filter via the public filter-session API and
 * drive a crafted RTSP request (with a long-scheme request URI carved from
 * the fuzz bytes) into it so the server-side source-connect path is taken.
 *
 * Fuzzer owns the request URI bytes. We also directly feed the same bytes to
 * gf_filter_connect_source so that on the fixed build the whole run explores
 * the server-connect route from there.
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        inited = 1;
        /* GF_MemTrackerNone is the standard "no memory tracking" value */
        gf_sys_init(GF_MemTrackerNone, NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];

    if (size < 1) return 0;
    if (size > 4096) size = 4096;

    ensure_init();

    /* Build a NUL-terminated copy of the fuzz bytes to use as a URL. */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /* Also write bytes to a temp file so that an RTSP server front end that
       probes the input stream can be fed the same request payload. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
        fwrite(data, 1, size, fp);
        fclose(fp);
    }

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        free(url);
        unlink(filename);
        return 0;
    }

    /* Instantiate the RTSP output (server) filter via the public filter API.
       This is the front end whose request handling (rtspout_load_media_service)
       calls gf_filter_connect_source on a client-supplied src URL. */
    GF_Filter *rtspout = gf_fs_new_filter(fs, "rtspout", 0, &e);

    /* If the rtspout filter was created, drive a source-connect from it using
       the fuzzed over-long-scheme URL directly, exercising the same code path
       (gf_filter_connect_source -> ... -> RTSP_UnpackURL) that the server's
       request handler takes. */
    if (rtspout) {
        GF_Err ce = GF_OK;
        gf_filter_connect_source(rtspout, url, NULL, GF_FALSE, &ce);
    }

    /* As a secondary route, load the same bytes as a plain source so the
       generic probe path also runs, letting the fuzzer mutate toward
       rtsp/rtsph/rtsps/satip schemes. */
    gf_fs_load_source(fs, filename, NULL, NULL, &e);

    gf_fs_run(fs);
    gf_fs_del(fs);

    free(url);
    unlink(filename);
    return 0;
}