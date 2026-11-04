#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H3: reach rtpin_rtsp_new via the SDP-driven RTSP control-URL branch.
 *
 * Route (new, not taken by accepted harnesses):
 *   gf_fs_load_source(sdp)  -> rtpin configure_pid path
 *   -> rtpin_add_stream(..., session_control)
 *   -> rtpin_rtsp_new(rtp, session_control)
 *   -> gf_rtsp_session_new(szCtrl, ...)
 *   -> RTSP_UnpackURL(szCtrl, ...)        <-- unbounded schema[10] copy
 *
 * The controlling field is the scheme/prefix (text before the first ':')
 * of the a=control: URL in the SDP. We splice raw fuzz bytes directly
 * into that field, giving libFuzzer the whole range (no clamp, so an
 * over-long scheme overflows the fixed stack buffer if unguarded).
 *
 * The SDP container (v=0 / o= / s= / m= / a=rtpmap) is emitted as fixed
 * header bytes so the library starts inside the right dialect; only the
 * a=control value is fuzzer-owned.
 */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];
    FILE *fp;
    char *ctrl;
    char *sdp;
    size_t sdp_len;

    if (!g_inited) {
        gf_sys_init(GF_MEMORY_NONE, NULL);
        g_inited = 1;
    }

    /* Carve: the fuzzer owns the entire a=control URL value.
       We do NOT inject a scheme/":" ourselves, because the PoC bytes
       begin with "rtsph://..." - letting the fuzz bytes supply the
       scheme preserves the bytes-to-API mapping and lets mutations
       vary the number of characters before the first ':'. */
    if (size == 0) return 0;
    if (size > (1u << 20)) size = 1u << 20; /* keep per-input work bounded */

    /* NUL-terminated copy of the control URL field (strip embedded NULs /
       newlines so it stays on one SDP line, but keep length & scheme). */
    ctrl = (char *) malloc(size + 1);
    if (!ctrl) return 0;
    {
        size_t i, j = 0;
        for (i = 0; i < size; i++) {
            unsigned char c = data[i];
            if (c == 0 || c == '\r' || c == '\n') continue;
            ctrl[j++] = (char) c;
        }
        ctrl[j] = 0;
    }
    if (ctrl[0] == 0) { free(ctrl); return 0; }

    /* Build a minimal SDP whose single media stream carries an
       a=control: line holding the fuzzer-controlled URL. */
    {
        static const char *hdr =
            "v=0\r\n"
            "o=- 0 0 IN IP4 127.0.0.1\r\n"
            "s=fuzz\r\n"
            "t=0 0\r\n"
            "c=IN IP4 0.0.0.0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 MP4V-ES/90000\r\n"
            "a=control:";
        static const char *ftr = "\r\n";
        size_t hlen = strlen(hdr);
        size_t flen = strlen(ftr);
        size_t clen = strlen(ctrl);

        sdp_len = hlen + clen + flen;
        sdp = (char *) malloc(sdp_len + 1);
        if (!sdp) { free(ctrl); return 0; }
        memcpy(sdp, hdr, hlen);
        memcpy(sdp + hlen, ctrl, clen);
        memcpy(sdp + hlen + clen, ftr, flen);
        sdp[sdp_len] = 0;
    }
    free(ctrl);

    /* Write SDP to a temp file so gf_fs_load_source picks the SDP/rtp
       demux chain (it probes by extension/content). */
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", (int) getpid());
    fp = fopen(filename, "wb");
    if (!fp) { free(sdp); return 0; }
    fwrite(sdp, 1, sdp_len, fp);
    fclose(fp);
    free(sdp);

    {
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            /* Drive the real route: load the SDP as a source. This builds
               the rtp input filter and, on PID configure, forwards the
               a=control URL into rtpin_add_stream -> rtpin_rtsp_new ->
               gf_rtsp_session_new -> RTSP_UnpackURL. */
            e = GF_OK;
            (void) gf_fs_load_source(fs, filename, NULL, NULL, &e);

            /* Also attach an inspector so the graph actually runs and
               configure_pid fires (the control URL is consumed there). */
            (void) gf_fs_load_filter(fs, "inspect:deep", &e);

            gf_fs_run(fs);
            gf_fs_del(fs);
        }
    }

    unlink(filename);
    return 0;
}