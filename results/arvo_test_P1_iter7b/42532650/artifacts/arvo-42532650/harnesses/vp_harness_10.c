#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* H6: reach RTSP_UnpackURL via gf_filter_connect_source.
 *
 * Route: a filelist (.txt) parent source lists URLs line by line.
 * filelist_process -> filelist_load_next -> gf_filter_connect_source(url)
 *   -> gf_fs_load_source_dest_internal -> rtp filter -> rtpin_rtsp_new
 *   -> gf_rtsp_session_new -> RTSP_UnpackURL.
 *
 * The fuzzer owns the scheme text (the characters before the first ':'),
 * which RTSP_UnpackURL copies one byte at a time into char schema[10]
 * without bounding the write index -> stack-buffer-overflow when the
 * scheme is longer than 9 chars.
 *
 * This differs from the accepted harnesses: it never calls
 * gf_rtsp_session_new / RTSP_UnpackURL directly, and it drives the
 * bytes through the filelist -> connect_source front end, exercising
 * filelist_load_next and gf_filter_connect_source (new route).
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MEMORY_NORMAL, NULL);
        inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char filename[256];

    if (size < 2) return 0;

    ensure_init();

    /* Carve the controlling field: scheme length (before the ':').
     * Give the fuzzer the full byte range — do NOT clamp to a safe value.
     * The remainder of the input is used as the scheme/host payload so the
     * fuzzer can explore different characters preceding the ':'. */
    size_t scheme_len = (size_t) data[0];           /* 0..255 */
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Build the rtsp-like URL scheme text from fuzz bytes. Keep only
     * printable, non-delimiter characters so we actually reach the
     * schema[] copy loop (which stops at the first ':'). */
    char scheme[300];
    size_t sp = 0;
    for (size_t i = 0; i < scheme_len && sp < sizeof(scheme) - 1; i++) {
        uint8_t c = payload_len ? payload[i % payload_len] : (uint8_t)('a' + (i % 26));
        if (c == ':' || c == '/' || c == '\n' || c == '\r' || c == '?' ||
            c < 0x21 || c > 0x7e)
            c = (uint8_t)('a' + (c % 26));
        scheme[sp++] = (char) c;
    }
    scheme[sp] = 0;

    /* If the fuzzer gave us an empty scheme, seed one so the loop still
     * runs; but let the length field itself decide how long it gets. */
    if (sp == 0) {
        /* ensure at least a valid rtsp-ish prefix so parsing proceeds */
        strcpy(scheme, "rtsp");
    }

    /* Assemble a minimal filelist (.txt) with a single entry: a URL whose
     * scheme is our (possibly over-long) text, followed by "://host/svc".
     * The filelist filter will hand this URL to gf_filter_connect_source. */
    char url_line[512];
    snprintf(url_line, sizeof(url_line), "%s://host/service\n", scheme);

    /* Write the filelist to a temp file and load it as a source. Using a
     * .txt extension makes GPAC resolve the filelist (txtin->filelist)
     * source filter for us. */
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_flist.%d.txt", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(url_line, 1, strlen(url_line), fp);
    fclose(fp);

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    e = GF_OK;
    /* Load the filelist as a source; this is the parent container whose
     * entry references our rtsp URL. */
    gf_fs_load_source(fs, filename, "ka=0", NULL, &e);

    /* Give it a sink so the chain actually gets built/processed. */
    gf_fs_load_filter(fs, "inspect", &e);

    /* Drive processing: filelist_process -> filelist_load_next ->
     * gf_filter_connect_source -> ... -> RTSP_UnpackURL. */
    gf_fs_run(fs);

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}