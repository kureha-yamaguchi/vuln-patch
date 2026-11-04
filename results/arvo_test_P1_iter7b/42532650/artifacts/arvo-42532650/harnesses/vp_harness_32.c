#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

static void ensure_init(void) {
    static int done = 0;
    if (!done) {
        gf_sys_init(0, NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 1) return 0;
    if (size > 65536) size = 65536;

    /* Carve the control URL (the field that matters) directly from the fuzz
       bytes, preserving the reference harness's byte-to-API mapping: the
       whole (data,size) buffer becomes the a=control value, which the SDP
       parser hands to rtpin_add_stream -> rtpin_rtsp_new -> gf_rtsp_session_new
       -> RTSP_UnpackURL. The PoC 'rtsph://:-1.1701...aaaa' thus lands as the
       control URL with an over-long scheme/prefix before the first ':'. */

    /* Build a minimal SDP container in memory. Fixed header makes the SDP
       demux take the RTSP-control branch; the fuzz bytes are the control URL. */
    static const char *sdp_head =
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=s\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 MP4V-ES/90000\r\n"
        "a=control:";
    static const char *sdp_tail = "\r\n";

    size_t head_len = strlen(sdp_head);
    size_t tail_len = strlen(sdp_tail);

    /* sanitize the control value: SDP line ends at CR/LF, so strip any CR/LF
       from the fuzz bytes so the whole value reaches the control URL parser. */
    char *ctrl = (char *)malloc(size + 1);
    if (!ctrl) return 0;
    size_t cl = 0;
    for (size_t i = 0; i < size; i++) {
        char c = (char)data[i];
        if (c == '\r' || c == '\n' || c == 0) continue;
        ctrl[cl++] = c;
    }
    ctrl[cl] = 0;

    size_t total = head_len + cl + tail_len;
    char *sdp = (char *)malloc(total + 1);
    if (!sdp) { free(ctrl); return 0; }
    memcpy(sdp, sdp_head, head_len);
    memcpy(sdp + head_len, ctrl, cl);
    memcpy(sdp + head_len + cl, sdp_tail, tail_len);
    sdp[total] = 0;
    free(ctrl);

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_sdp.%d.sdp", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(sdp); return 0; }
    fwrite(sdp, 1, total, fp);
    fclose(fp);
    free(sdp);

    /* Drive the SDP source through the filter session: the rtp input filter
       configures a PID from the SDP and calls rtpin_add_stream with the
       a=control URL, reaching rtpin_rtsp_new -> gf_rtsp_session_new ->
       RTSP_UnpackURL via the stream-setup branch (H3) rather than ctx->src. */
    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    return 0;
}