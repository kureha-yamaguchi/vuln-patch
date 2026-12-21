#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "rtsps://host:";
    static const char suffix[] = "/service";
    char filename[256];
    char *url;
    size_t offset = 0, port_size, i;
    FILE *fp;
    GF_FilterSession *fs;
    GF_Filter *file_src;
    GF_Err e;

    if (!size || size > 16384) return 0;

    /*
     * Keep the recorded input unchanged for the reference harness's file
     * route. For the secure-RTSP route, reuse its authority-port substring
     * when the seed has the recorded rtsph://: prefix.
     */
    if (size >= 9 && !memcmp(data, "rtsph://:", 9))
        offset = 9;
    port_size = size - offset;

    url = malloc((sizeof(prefix) - 1) + port_size + sizeof(suffix));
    if (!url) return 0;
    memcpy(url, prefix, sizeof(prefix) - 1);
    for (i = 0; i < port_size; ++i) {
        unsigned char c = data[offset + i];
        /* Keep the entire fuzzer-controlled field inside the port. */
        if (!c || c == '/' || c == '?' || c == '#' ||
            c == ':' || c == '@' || c < 0x21 || c >= 0x7f)
            c = 'a';
        url[sizeof(prefix) - 1 + i] = (char)c;
    }
    memcpy(url + sizeof(prefix) - 1 + port_size, suffix, sizeof(suffix));

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) {
        free(url);
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        file_src = gf_fs_load_source(fs, filename, NULL, NULL, &e);

        /* Exercise the destination entry point with the same secure URL
           before loading it directly as an RTSP source. */
        if (file_src)
            gf_filter_connect_destination(file_src, url, &e);

        gf_fs_load_source(fs, url, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);
    free(url);
    return 0;
}