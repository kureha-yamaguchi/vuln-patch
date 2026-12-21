#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>

struct rtsp_request {
    GF_FilterSession *fs;
    const char *request;
    size_t request_len;
    unsigned short port;
};

static void *send_rtsp_request(void *opaque)
{
    struct rtsp_request *r = (struct rtsp_request *)opaque;
    struct sockaddr_in addr;
    int fd = -1;
    int attempt;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(r->port);

    /* The filter session starts listening when gf_fs_run begins. */
    for (attempt = 0; attempt < 6; ++attempt) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) break;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            break;
        close(fd);
        fd = -1;
        poll(NULL, 0, 1);
    }

    if (fd >= 0) {
        size_t sent = 0;
        while (sent < r->request_len) {
            ssize_t n = send(fd, r->request + sent,
                             r->request_len - sent, MSG_NOSIGNAL);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        if (sent == r->request_len) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            /* Leave time for DESCRIBE to dispatch its media-service load. */
            poll(&pfd, 1, 4);
        }
        close(fd);
    }

    gf_fs_stop(r->fs);
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static unsigned long invocation;
    static const char authority[] = "rtsp://127.0.0.1:";
    static const char service[] = "/service";
    const uint8_t *port_bytes = data;
    size_t port_len = size;
    size_t url_len, request_capacity;
    char *url, *request;
    char server_args[80];
    char filename[256];
    GF_FilterSession *fs;
    GF_Filter *server;
    GF_Err e;
    unsigned short server_port;
    pthread_t client;
    struct rtsp_request job;
    int request_len;
    FILE *fp;

    if (size > (size_t)-1 - 256) return 0;

    /*
     * The recorded file begins "rtsph://:". Reuse everything following
     * that authority colon as the mutable port field. Other mutations can
     * supply the field directly. Do not impose a component-length limit.
     */
    if (size >= 9 && !memcmp(data, "rtsph://:", 9)) {
        port_bytes = data + 9;
        port_len = size - 9;
    }
    for (size_t i = 0; i < port_len; ++i) {
        uint8_t c = port_bytes[i];
        if (!c || c == '\r' || c == '\n' || c == ' ' ||
            c == '/' || c == '?' || c == '#') {
            port_len = i;
            break;
        }
    }

    url_len = sizeof(authority) - 1 + port_len + sizeof(service) - 1;
    url = malloc(url_len + 1);
    if (!url) return 0;
    memcpy(url, authority, sizeof(authority) - 1);
    memcpy(url + sizeof(authority) - 1, port_bytes, port_len);
    memcpy(url + sizeof(authority) - 1 + port_len,
           service, sizeof(service));

    request_capacity = url_len + 128;
    request = malloc(request_capacity);
    if (!request) {
        free(url);
        return 0;
    }
    request_len = snprintf(request, request_capacity,
                           "DESCRIBE %s RTSP/1.0\r\n"
                           "CSeq: 1\r\n"
                           "Accept: application/sdp\r\n\r\n", url);
    free(url);
    if (request_len < 0 || (size_t)request_len >= request_capacity) {
        free(request);
        return 0;
    }

    /* Exercise the RTSP-output media-service route before the seed's
       original file-list route can encounter the vulnerable parser. */
    server_port = (unsigned short)(40000 + (++invocation % 20000));
    snprintf(server_args, sizeof(server_args),
             "rtspout:port=%u", (unsigned)server_port);
    fs = gf_fs_new_defaults(0);
    if (fs) {
        server = gf_fs_load_filter(fs, server_args, &e);
        if (server) {
            const char *configured_port =
                gf_filter_get_arg_str(server, "port", NULL);
            if (configured_port) {
                char *end;
                long value = strtol(configured_port, &end, 10);
                if (end != configured_port && !*end &&
                    value > 0 && value <= 65535)
                    server_port = (unsigned short)value;
            }

            job.fs = fs;
            job.request = request;
            job.request_len = (size_t)request_len;
            job.port = server_port;
            if (pthread_create(&client, NULL, send_rtsp_request, &job) == 0) {
                gf_fs_run(fs);
                pthread_join(client, NULL);
            }
        }
        gf_fs_del(fs);
    }
    free(request);

    /* Preserve the reference target's raw bytes-to-file API mapping. */
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());
    fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    fs = gf_fs_new_defaults(0);
    if (fs) {
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
        gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
        gf_fs_run(fs);
        gf_fs_del(fs);
    }
    unlink(filename);
    return 0;
}