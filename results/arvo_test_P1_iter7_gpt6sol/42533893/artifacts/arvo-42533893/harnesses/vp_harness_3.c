#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>
#include "internal/libspdm_common_lib.h"

static libspdm_context_t *context;
static uint8_t log_buffer[65536];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    return FuzzerInitialize(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    spdm_chunk_send_request_t request;
    uint32_t large_message_size;
    size_t capacity;
    size_t occupancy;

    if (context == NULL) {
        context = calloc(1, libspdm_get_context_size());
        if (context == NULL) {
            return 0;
        }
        if (libspdm_init_context(context) != LIBSPDM_STATUS_SUCCESS) {
            free(context);
            context = NULL;
            return 0;
        }
    }

    if (size >= 13) {
        capacity = (size_t)data[2] | ((size_t)data[3] << 8);
        occupancy = ((size_t)data[0] | ((size_t)data[1] << 8)) %
                    (capacity + 1);

        memset(log_buffer, 0, capacity);
        context->msg_log.buffer = log_buffer;
        context->msg_log.max_buffer_size = capacity;
        context->msg_log.buffer_size = occupancy;
        context->msg_log.mode = LIBSPDM_MSG_LOG_MODE_ENABLE;
        context->msg_log.status = 0;

        memset(&request, 0, sizeof(request));
        request.header.spdm_version = 0x12;
        request.header.request_response_code = SPDM_CHUNK_SEND;
        request.header.param1 =
            data[4] & SPDM_CHUNK_SEND_REQUEST_ATTRIBUTE_LAST_CHUNK;
        request.header.param2 = data[5];
        request.chunk_seq_no = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
        request.chunk_size = (uint16_t)data[8] | ((uint16_t)data[9] << 8);
        large_message_size = (uint32_t)data[9] |
                             ((uint32_t)data[10] << 8) |
                             ((uint32_t)data[11] << 16) |
                             ((uint32_t)data[12] << 24);

        /* Log a constructed SPDM 1.2 prefix, then the original input.
         * Both lengths describe bytes actually accessible at their sources. */
        libspdm_append_msg_log(context, &request, sizeof(request));
        libspdm_append_msg_log(context, &large_message_size,
                              sizeof(large_message_size));
        libspdm_append_msg_log(context, (void *)data, size);

        /* Exercise the already-full state as well as the transition to it. */
        libspdm_append_msg_log(context, &request, sizeof(request));
    }

    /* Preserve the reference target's bytes-to-API mapping for the seed. */
    return FuzzerTestOneInput(data, size);
}