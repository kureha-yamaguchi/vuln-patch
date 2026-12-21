#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* The RTSP session is opaque to this target. */
extern void *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
extern GF_Err gf_rtsp_load_service_name(void *sess, char *URL);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static GF_FilterSession *fs;
    static void *sess;
    static const char prefix[] = "rtsph://host:";
    static const char suffix[] = "/service";
    size_t start = 0, end, port_len;
    char *url;

    if (!initialized) {
        char initial_url[] = "rtsph://host:554/service";
        initialized = 1;
        fs = gf_fs_new_defaults(0);
        if (fs)
            sess = gf_rtsp_session_new(initial_url, 554);
    }
    if (!sess) return 0;

    /* The recorded seed begins with "rtsph://:". Its remaining bytes are
       the port field; mutations can also supply a port without that prefix. */
    if (size >= 9 && !memcmp(data, "rtsph://:", 9))
        start = 9;

    end = start;
    while (end < size && data[end] != '/' && data[end] != '\0')
        ++end;
    port_len = end - start;

    if (port_len > SIZE_MAX - sizeof(prefix) - sizeof(suffix))
        return 0;
    url = malloc((sizeof(prefix) - 1) + port_len + sizeof(suffix));
    if (!url) return 0;

    memcpy(url, prefix, sizeof(prefix) - 1);
    memcpy(url + sizeof(prefix) - 1, data + start, port_len);
    memcpy(url + sizeof(prefix) - 1 + port_len, suffix, sizeof(suffix));

    gf_rtsp_load_service_name(sess, url);

    free(url);
    return 0;
}