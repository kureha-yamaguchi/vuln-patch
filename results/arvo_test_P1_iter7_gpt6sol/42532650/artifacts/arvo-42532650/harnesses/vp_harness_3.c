#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* This entry point is absent from some OSS-Fuzz builds of GPAC. */
extern GF_Err gf_rtsp_load_service_name(void *sess, char *url)
    __attribute__((weak));
extern void *gf_rtsp_session_new(char *url, unsigned short default_port);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static void *session;
    static int session_initialized;
    static char base_url[] = "rtsph://host:554/service";
    static const char prefix[] = "rtsph://host:";
    static const char suffix[] = "/service";

    char *raw, *variant;
    size_t offset = 0, port_len = 0;
    size_t prefix_len = sizeof(prefix) - 1;
    size_t suffix_len = sizeof(suffix) - 1;

    if (!size || size > 65536)
        return 0;

    raw = malloc(size + 1);
    if (!raw)
        return 0;
    memcpy(raw, data, size);
    raw[size] = '\0';

    /* The recorded URL begins "rtsph://:". Keep its port bytes intact. */
    if (size >= 9 && !memcmp(data, "rtsph://:", 9))
        offset = 9;

    while (offset + port_len < size) {
        uint8_t c = data[offset + port_len];
        if (!c || c == '/' || c == '?' || c == ':')
            break;
        port_len++;
    }

    variant = malloc(prefix_len + port_len + suffix_len + 1);
    if (!variant) {
        free(raw);
        return 0;
    }
    memcpy(variant, prefix, prefix_len);
    memcpy(variant + prefix_len, data + offset, port_len);
    memcpy(variant + prefix_len + port_len, suffix, suffix_len);
    variant[prefix_len + port_len + suffix_len] = '\0';

    if (gf_rtsp_load_service_name) {
        if (!session_initialized) {
            session = gf_rtsp_session_new(base_url, 554);
            session_initialized = 1;
        }
        if (session) {
            /* Preserve the seed's direct bytes-to-URL mapping first. */
            gf_rtsp_load_service_name(session, raw);
            /* Exercise the same parser with an explicit host and service. */
            gf_rtsp_load_service_name(session, variant);
        }
    } else {
        /* The service-name symbol is unavailable in this build. Exercise a
           different public source-probing route before loading the URL. */
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (fs) {
            GF_Err err;
            gf_fs_is_supported_source(fs, variant, NULL);
            gf_fs_load_source(fs, variant, NULL, NULL, &err);
            gf_fs_del(fs);
        }
    }

    free(variant);
    free(raw);
    return 0;
}