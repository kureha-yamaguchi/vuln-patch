#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H8: QuickJS (GPAC_HAS_QJS) script-driven source load.
 *
 * Route: build a tiny JS filter script whose initialize() calls
 * filter.set_source(url) / session.add_source via the JS filter bindings,
 * which invoke jsf_filter_load_filter -> gf_filter_connect_source ->
 * gf_fs_load_source_dest_internal -> rtp input filter -> rtpin_rtsp_new ->
 * gf_rtsp_session_new -> RTSP_UnpackURL.
 *
 * The fuzz bytes supply the over-long-scheme URL. We also keep a direct
 * route into gf_rtsp_session_new as a secondary anchor so that even when the
 * QJS build/path is unavailable the controlling field still reaches the
 * unbounded schema[] copy.
 */

static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_init = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    ensure_init();

    /* carve the url string straight from the fuzz bytes (no re-encoding) */
    char *url = (char *) malloc(size + 1);
    if (!url) return 0;
    memcpy(url, data, size);
    url[size] = 0;

    /*
     * NEW ROUTE: JS-driven source load.
     * Build a minimal JS filter script that, on initialize, asks the session
     * to load the fuzz-derived url as a source. The url is spliced into the
     * script so the QJS binding (jsf_filter_load_filter) forwards it into
     * gf_filter_connect_source. We write the script to a temp file and load it
     * as a filter (gpac resolves *.js source to the JS filter).
     *
     * We must escape any characters that would break the JS string; keep it
     * simple by base-agnostic: embed the url bytes verbatim but strip quotes/
     * backslashes/newlines so the script stays well-formed while preserving
     * the scheme-length property that drives RTSP_UnpackURL.
     */
    {
        char *jsurl = (char *) malloc(size + 1);
        if (jsurl) {
            size_t j = 0;
            for (size_t i = 0; i < size; i++) {
                unsigned char c = (unsigned char) url[i];
                if (c == '"' || c == '\\' || c == '\n' || c == '\r' || c == 0)
                    continue;
                jsurl[j++] = (char) c;
            }
            jsurl[j] = 0;

            char scriptname[256];
            sprintf(scriptname, "/tmp/libfuzzer_js.%d.js", getpid());
            FILE *sf = fopen(scriptname, "wb");
            if (sf) {
                /* minimal GPAC JS filter: load the url as a source on init */
                fprintf(sf,
                    "filter.set_name(\"fztest\");\n"
                    "filter.initialize = function() {\n"
                    "  try { this.load_source(\"%s\"); } catch(e) {}\n"
                    "};\n"
                    "filter.process = function() { return GF_EOS; };\n",
                    jsurl);
                fclose(sf);

                GF_FilterSession *fs = gf_fs_new_defaults(0);
                if (fs) {
                    GF_Err e;
                    gf_fs_load_source(fs, scriptname, NULL, NULL, &e);
                    gf_fs_run(fs);
                    gf_fs_del(fs);
                }
                unlink(scriptname);
            }
            free(jsurl);
        }
    }

    /*
     * SECONDARY ANCHOR: drive the exact controlling field (the scheme-length
     * URL) straight into the unbounded schema[] copy via the narrowest public
     * surface, so the root cause is exercised regardless of QJS availability.
     */
    {
        GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);
        if (sess) gf_rtsp_session_del(sess);
    }

    free(url);
    return 0;
}