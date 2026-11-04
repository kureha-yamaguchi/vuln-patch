#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* H3: SDP-driven RTSP control URL route into rtpin_rtsp_new -> gf_rtsp_session_new
 * -> RTSP_UnpackURL. We build a minimal SDP whose a=control attribute carries an
 * RTSP URL with a fuzz-controlled (possibly over-long) scheme/prefix, and load it
 * as an sdp:// source. rtpin then configures a PID and, when setting up the stream,
 * passes the control URL into rtpin_add_stream -> rtpin_rtsp_new which forwards it
 * unbounded to RTSP_UnpackURL (schema[10] fixed buffer). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(0, NULL);
        inited = 1;
    }

    if (size < 1) return 0;

    /* Carve the control-URL scheme/prefix from the fuzz bytes.
     * Give libFuzzer the whole range of the scheme field - do not clamp it. */
    size_t scheme_len = size;
    if (scheme_len > 512) scheme_len = 512; /* keep per-input work small */

    char *scheme = (char *) malloc(scheme_len + 1);
    if (!scheme) return 0;
    memcpy(scheme, data, scheme_len);
    scheme[scheme_len] = 0;
    /* strip embedded NULs and anything that would break the SDP line / URL parse
     * before the first ':' - keep bytes that stay in the scheme prefix */
    for (size_t i = 0; i < scheme_len; i++) {
        unsigned char c = (unsigned char) scheme[i];
        if (c == 0 || c == '\n' || c == '\r' || c == ' ' || c == '\t'
            || c == ':' || c == '/' || c == '?' || c == '@') {
            scheme[i] = 'a';
        }
    }

    /* Build a minimal SDP blob with an a=control line whose value is an RTSP URL
     * of the form <scheme>://host/stream . The scheme prefix (chars before ':')
     * is attacker-controlled and may exceed sizeof(schema)==10. */
    size_t sdp_cap = scheme_len + 512;
    char *sdp = (char *) malloc(sdp_cap);
    if (!sdp) { free(scheme); return 0; }

    int n = snprintf(sdp, sdp_cap,
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=fuzz\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "a=control:%s://127.0.0.1/stream\r\n"
        "m=audio 0 RTP/AVP 0\r\n"
        "a=control:%s://127.0.0.1/trackID=1\r\n"
        "a=rtpmap:0 PCMU/8000\r\n",
        scheme, scheme);
    free(scheme);
    if (n <= 0) { free(sdp); return 0; }

    /* Load the SDP directly from memory via the gpac:// / data embedding is not
     * available through the public header here, so write a small temp file and
     * load it as an sdp:// source. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.sdp", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); return 0; }
    fwrite(sdp, (size_t) n, 1, fp);
    fclose(fp);
    free(sdp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { unlink(filename); return 0; }

    GF_Err e;
    /* Force the SDP parser / RTP input filter via an explicit scheme so the
     * session routes the control URL through rtpin_add_stream -> rtpin_rtsp_new. */
    char url[320];
    snprintf(url, sizeof(url), "sdp://%s", filename);
    GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
    if (!src) {
        /* fall back to plain file load so the sdp demux still gets selected */
        src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}