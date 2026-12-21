#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t start = 0, host_len = 0, i;
    char *url;
    GF_FilterSession *fs;
    GF_Err e;

    if (size > (size_t)-1 - 14)
        return 0;

    /* If the seed contains a URL, use its authority value as the hostname.
       The hostname bytes themselves are copied unchanged. */
    for (i = 0; i + 2 < size && i < 16; ++i) {
        if (data[i] == ':' && data[i + 1] == '/' && data[i + 2] == '/') {
            start = i + 3;
            if (start < size && data[start] == ':')
                ++start;
            break;
        }
    }

    while (start + host_len < size) {
        uint8_t c = data[start + host_len];
        if (!c || c == ':' || c == '/' || c == '?' || c == '#' ||
            c == '@' || c == '[' || c == ']' || c == '\\')
            break;
        ++host_len;
    }
    if (!host_len)
        return 0;

    url = malloc(host_len + 14);
    if (!url)
        return 0;
    memcpy(url, "rtsp://", 7);
    memcpy(url + 7, data + start, host_len);
    memcpy(url + 7 + host_len, "/track", 7);

    /* Exercise a separately initialized RTSP source before the full-length
       hostname. This shorter source uses the same unmodified hostname bytes. */
    {
        char pre_url[7 + 64 + 7];
        size_t pre_len = host_len < 64 ? host_len : 64;
        GF_FilterSession *pre_fs = gf_fs_new_defaults(0);

        memcpy(pre_url, "rtsp://", 7);
        memcpy(pre_url + 7, data + start, pre_len);
        memcpy(pre_url + 7 + pre_len, "/track", 7);

        if (pre_fs) {
            GF_Filter *pre_src =
                gf_fs_load_source(pre_fs, pre_url, NULL, NULL, &e);
            if (pre_src)
                gf_filter_disable_inputs(pre_src);
            gf_fs_del(pre_fs);
        }
    }

    fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Filter *src = gf_fs_load_source(fs, url, NULL, NULL, &e);
        if (src)
            gf_fs_run(fs);
        gf_fs_del(fs);
    }

    free(url);
    return 0;
}