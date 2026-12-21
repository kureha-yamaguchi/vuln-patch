#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char raw_path[256], sdp_path[256];
    size_t port_start = 0, port_end = size, i;
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *src;
    GF_Err e;

    if (!size) return 0;

    /*
     * The seed is a URL. Take its authority's port substring without
     * shortening it; if mutations remove that structure, use all the bytes
     * as the candidate port.
     */
    if (size >= 3) {
        for (i = 0; i < size - 2; i++) {
            if (data[i] == ':' && data[i + 1] == '/' && data[i + 2] == '/') {
                size_t j;
                for (j = i + 3; j < size; j++) {
                    if (data[j] == '/' || data[j] == '\0' ||
                        data[j] == '\r' || data[j] == '\n')
                        break;
                    if (data[j] == ':') {
                        port_start = j + 1;
                        break;
                    }
                }
                break;
            }
        }
    }
    for (i = port_start; i < size; i++) {
        if (data[i] == '/' || data[i] == '\0' ||
            data[i] == '\r' || data[i] == '\n') {
            port_end = i;
            break;
        }
    }

    snprintf(sdp_path, sizeof(sdp_path), "/tmp/libfuzzer.%d.sdp", getpid());
    fp = fopen(sdp_path, "wb");
    if (fp) {
        fputs("v=0\r\n"
              "o=- 0 0 IN IP4 127.0.0.1\r\n"
              "s=fuzz\r\n"
              "t=0 0\r\n"
              "c=IN IP4 127.0.0.1\r\n"
              "m=audio 5004 RTP/AVP 0\r\n"
              "a=rtpmap:0 PCMU/8000\r\n"
              "a=control:rtsp://127.0.0.1:", fp);
        fwrite(data + port_start, 1, port_end - port_start, fp);
        fputs("/trackID=1\r\n", fp);
        fclose(fp);

        /* Exercise the SDP media-control path before the original path. */
        fs = gf_fs_new_defaults(0);
        if (fs) {
            src = gf_fs_load_source(fs, sdp_path, NULL, NULL, &e);
            if (src) {
                gf_filter_prevent_blocking(src, GF_TRUE);
                gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
                gf_fs_run(fs);
            }
            gf_fs_del(fs);
        }
        unlink(sdp_path);
    }

    /* Preserve the reference harness's raw bytes-to-source mapping. */
    snprintf(raw_path, sizeof(raw_path), "/tmp/libfuzzer.%d", getpid());
    fp = fopen(raw_path, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, raw_path, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(raw_path);
    return 0;
}